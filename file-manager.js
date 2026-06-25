const path = require("path");
const fs = require("fs");
const os = require("os");
const { pipeline } = require("stream/promises");
const z = require("zod");

const fsPromises = fs.promises;
const BASE_PATH = path.join(os.homedir(), "File_Storage");
const BucketPath = "./secure/buckets.json";
const MAX_SIZE = 1024 * 1024 * 1024 * 100; // 100GB

// Ensure the base path exists
fs.mkdirSync(path.resolve(BASE_PATH), { recursive: true });
fs.mkdirSync(path.dirname(BucketPath), { recursive: true });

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
        // BUG FIX: bucket subdirectory must exist on disk, not just in the JSON registry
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

    let index = buckets.findIndex((b) => bucket.name === bucket);
    if (index !== -1) {
        buckets[index].items += 1;
        buckets[index].files.push(safeName);
        fs.writeFileSync(BucketPath, JSON.stringify(buckets, null, 2), "utf8");
    }

    return destPath;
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

module.exports = {
    createBucket,
    getBuckets,
    getBucketById,
    getBucketByName,
    getUsage,
    saveFileToDisk,
    getFileStream,
    resolveFilePath,
    MAX_SIZE,
};
