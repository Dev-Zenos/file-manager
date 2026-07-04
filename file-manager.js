const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const { pipeline } = require("stream/promises");
const z = require("zod");

const fsPromises = fs.promises;
const BASE_PATH = "/var/lib/filemanager/storage";
const BucketPath = "./secure/buckets.json";
const MULTIPART_TMP_PATH = path.join(BASE_PATH, ".multipart");
const MAX_SIZE = 1024 * 1024 * 1024 * 100; // 100GB

// Ensure the base path exists
fs.mkdirSync(path.resolve(BASE_PATH), { recursive: true });
fs.mkdirSync(path.dirname(BucketPath), { recursive: true });
fs.mkdirSync(MULTIPART_TMP_PATH, { recursive: true });

// In-memory tracking of in-progress multipart uploads. These are inherently
// short-lived (a single upload session), so it's fine that this doesn't
// survive a server restart — an interrupted upload just needs to be retried
// by the client, same as with real S3 after enough time passes.
const multipartUploads = new Map(); // uploadId -> { bucket, filename, parts: Map<partNumber, {etag, size}> }

let buckets = fs.existsSync(BucketPath)
    ? JSON.parse(fs.readFileSync(BucketPath, "utf8"))
    : [];

const BucketSchema = z.object({
    id: z.string().uuid(),
    name: z.string().min(2).max(50),
    items: z.number().nonnegative(),
    files: z.array(z.string()),
    createdAt: z.number().positive(),
});

/**
 * Resolves and validates a file path within a bucket.
 * Returns the absolute path if the file exists, throws otherwise.
 * Used by both the direct-auth and signed-URL download paths.
 *
 * @param {string} bucket    - bucket name
 * @param {string} filename  - file name
 * @returns {string} absolute path to the file
 */
async function resolveFilePath(bucket, filename) {
    if (!getBucketByName(bucket)) {
        throw Object.assign(new Error(`Bucket "${bucket}" does not exist.`), {
            code: "NOT_FOUND",
        });
    }

    // Guard against path traversal in both segments
    const safeBucket = path.basename(bucket);
    const safeFilename = path.basename(filename);
    const filePath = path.join(BASE_PATH, safeBucket, safeFilename);

    try {
        await fsPromises.access(filePath, fs.constants.R_OK);
    } catch {
        throw Object.assign(
            new Error(
                `File "${safeFilename}" not found in bucket "${safeBucket}".`,
            ),
            { code: "NOT_FOUND" },
        );
    }

    return filePath;
}

async function calculateSize(dirPath) {
    let total = 0;
    const entries = await fsPromises.readdir(dirPath, { withFileTypes: true });
    for (const entry of entries) {
        const fullPath = path.join(dirPath, entry.name);
        if (entry.isDirectory()) {
            total += await calculateSize(fullPath);
        } else if (entry.isFile()) {
            const stats = await fsPromises.stat(fullPath);
            total += stats.size;
        }
    }
    return total;
}

async function getUsage() {
    let totalSize = 0;
    try {
        const entries = await fsPromises.readdir(BASE_PATH, {
            withFileTypes: true,
        });

        for (const entry of entries) {
            const fullPath = path.join(BASE_PATH, entry.name);

            if (entry.isDirectory()) {
                totalSize += await calculateSize(fullPath);
            } else if (entry.isFile()) {
                const stats = await fsPromises.stat(fullPath);
                totalSize += stats.size;
            }
        }
        return totalSize;
    } catch (error) {
        if (error.code === "ENOENT") {
            return 0;
        }
        console.error(`Error reading directory ${BASE_PATH}:`, error);
        return 0;
    }
}

function createBucket(bucket) {
    const validated = BucketSchema.safeParse(bucket);
    if (validated.success) {
        const bucketDir = path.join(BASE_PATH, validated.data.name);
        fs.mkdirSync(bucketDir, { recursive: true });

        buckets.push(validated.data);
        fs.writeFileSync(BucketPath, JSON.stringify(buckets, null, 2), "utf8");
        return validated.data;
    } else {
        throw new Error(
            "Invalid bucket parameters: " + JSON.stringify(validated.error),
        );
    }
}

function getBuckets() {
    return buckets;
}

function getBucketById(id) {
    return buckets.find((bucket) => bucket.id === id);
}

function getBucketByName(name) {
    return buckets.find((bucket) => bucket.name === name);
}

/**
 * Saves a readable stream to disk under BASE_PATH/<bucket>/<filename>.
 * Enforces the MAX_SIZE cap before writing.
 * @param {string} filename  - the name to save the file as
 * @param {string} bucket - the name of the bucket to save the file in
 * @param {stream.Readable} readableStream - the incoming data stream
 */
async function saveFileToDisk(filename, bucket, readableStream) {
    if (!getBucketByName(bucket)) {
        throw new Error(`Bucket "${bucket}" does not exist.`);
    }

    const currentUsage = await getUsage();
    if (currentUsage >= MAX_SIZE) {
        throw new Error("Storage limit reached. Cannot accept new files.");
    }

    // Sanitize filename to prevent path traversal (e.g. "../../etc/passwd")
    const safeName = path.basename(filename);
    const bucketDir = path.join(BASE_PATH, path.basename(bucket));
    const destPath = path.join(bucketDir, safeName);

    const writeStream = fs.createWriteStream(destPath);

    await pipeline(readableStream, writeStream);

    let index = buckets.findIndex((b) => b.name === bucket);
    if (index !== -1) {
        buckets[index].items += 1;
        buckets[index].files.push(safeName);
        fs.writeFileSync(BucketPath, JSON.stringify(buckets, null, 2), "utf8");
    }

    return { path: destPath, filename: safeName };
}

/**
 * Returns a readable stream for the file plus its stat metadata.
 * The caller is responsible for piping the stream to the response.
 *
 * @param {string} bucket
 * @param {string} filename
 * @returns {{ stream: fs.ReadStream, stat: fs.Stats, filePath: string }}
 */
async function getFileStream(bucket, filename) {
    const filePath = await resolveFilePath(bucket, filename);
    const stat = await fsPromises.stat(filePath);
    const stream = fs.createReadStream(filePath);
    return { stream, stat, filePath };
}

/**
 * Streams a file through MD5 without loading it into memory, so ETag
 * calculation is consistent for a file of any size. Used so GetObject/
 * HeadObject report the *same* ETag that PutObject returned for that file's
 * content — important for clients (like photo backup apps) that compare
 * ETags to decide whether a file has already been uploaded.
 */
async function computeFileETag(filePath) {
    return new Promise((resolve, reject) => {
        const hash = crypto.createHash("md5");
        const stream = fs.createReadStream(filePath);
        stream.on("data", (chunk) => hash.update(chunk));
        stream.on("end", () => resolve(hash.digest("hex")));
        stream.on("error", reject);
    });
}

// ─── Multipart upload ───────────────────────────────────────────────────────

function partPath(uploadId, partNumber) {
    return path.join(MULTIPART_TMP_PATH, uploadId, `${partNumber}.part`);
}

function createMultipartUpload(bucket, filename) {
    if (!getBucketByName(bucket)) {
        throw Object.assign(new Error(`Bucket "${bucket}" does not exist.`), {
            code: "NOT_FOUND",
        });
    }
    const uploadId = crypto.randomUUID();
    fs.mkdirSync(path.join(MULTIPART_TMP_PATH, uploadId), { recursive: true });
    multipartUploads.set(uploadId, {
        bucket,
        filename: path.basename(filename),
        parts: new Map(),
    });
    return uploadId;
}

/** Streams a single part to a temp file and records its ETag. */
async function writeMultipartPart(uploadId, partNumber, readableStream) {
    const session = multipartUploads.get(uploadId);
    if (!session) {
        throw Object.assign(new Error(`Unknown uploadId "${uploadId}".`), {
            code: "NOT_FOUND",
        });
    }

    const destPath = partPath(uploadId, partNumber);
    const writeStream = fs.createWriteStream(destPath);
    const hash = crypto.createHash("md5");
    readableStream.on("data", (chunk) => hash.update(chunk));
    await pipeline(readableStream, writeStream);

    const stat = await fsPromises.stat(destPath);
    const etag = hash.digest("hex");
    session.parts.set(partNumber, { etag, size: stat.size });
    return etag;
}

/**
 * Assembles previously-uploaded parts (in the order the client specifies —
 * S3 does not require them to have been uploaded in order) into the final
 * file, verifies each part's ETag matches what was actually written, and
 * returns an S3-style multipart ETag: md5(concat(part md5s)) + "-" + count.
 */
async function completeMultipartUpload(uploadId, requestedParts) {
    const session = multipartUploads.get(uploadId);
    if (!session) {
        throw Object.assign(new Error(`Unknown uploadId "${uploadId}".`), {
            code: "NOT_FOUND",
        });
    }
    if (!requestedParts.length) {
        throw new Error("CompleteMultipartUpload requires at least one part.");
    }

    const { bucket, filename } = session;
    const bucketDir = path.join(BASE_PATH, path.basename(bucket));
    const destPath = path.join(bucketDir, filename);
    const writeStream = fs.createWriteStream(destPath);
    const combinedMd5 = crypto.createHash("md5");

    try {
        for (const { partNumber, etag } of requestedParts) {
            const recorded = session.parts.get(partNumber);
            if (!recorded) {
                throw new Error(`Part ${partNumber} was never uploaded.`);
            }
            const normalizedEtag = etag.replace(/"/g, "");
            if (recorded.etag !== normalizedEtag) {
                throw new Error(`ETag mismatch for part ${partNumber}.`);
            }
            const data = await fsPromises.readFile(
                partPath(uploadId, partNumber),
            );
            combinedMd5.update(Buffer.from(recorded.etag, "hex"));
            await new Promise((resolve, reject) => {
                writeStream.write(data, (err) =>
                    err ? reject(err) : resolve(),
                );
            });
        }
    } finally {
        writeStream.end();
    }

    const finalEtag = `${combinedMd5.digest("hex")}-${requestedParts.length}`;

    let index = buckets.findIndex((b) => b.name === bucket);
    if (index !== -1 && !buckets[index].files.includes(filename)) {
        buckets[index].items += 1;
        buckets[index].files.push(filename);
        fs.writeFileSync(BucketPath, JSON.stringify(buckets, null, 2), "utf8");
    }

    await abortMultipartUpload(uploadId); // cleans up temp part files
    return { etag: finalEtag, path: destPath, filename };
}

async function abortMultipartUpload(uploadId) {
    multipartUploads.delete(uploadId);
    const dir = path.join(MULTIPART_TMP_PATH, uploadId);
    await fsPromises.rm(dir, { recursive: true, force: true });
}

function getMultipartUpload(uploadId) {
    return multipartUploads.get(uploadId);
}

module.exports = {
    createBucket,
    getBuckets,
    getBucketById,
    getBucketByName,
    getUsage,
    saveFileToDisk,
    getFileStream,
    resolveFilePath,
    computeFileETag,
    createMultipartUpload,
    writeMultipartPart,
    completeMultipartUpload,
    abortMultipartUpload,
    getMultipartUpload,
    MAX_SIZE,
    BASE_PATH,
    BucketPath,
};
