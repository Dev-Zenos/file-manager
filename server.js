/* Roadmap
    - Allocate explicitly 100GB of storage (for now), along with endpoints to return the current usage and available space.
    - All files should be stored permanently, and maybe in the future have a parameter to specify the time for temp storage along with automated cleanup 
    - Have it organized in buckets, similar to AWS S3. 
    - Access control and authentication should be strictly managed with API keys with explicit access for specific actions and buckets and allowed ips (IE no blanket admin keys). 
    - Clear logging of all operations, ensuring to log the time, user/api key, and the action. 
    - Access links to files will have a default expiration time, with a parameter for longer acess but once access expires, return error code 403
    - Look into backup methods, as current server is unreliable and prone to complete shutdowns frequently, + data is on harddrive.    
*/

// TODO: Make a middleware that logs all respones that server sends back.

const express = require("express");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { create } = require("xmlbuilder2");
const fsPromises = require("fs").promises;
const fs = require("fs");
const path = require("path");
const { pipeline } = require("stream/promises");

// test
const {
    logRequest,
    checkAPIKeyAuth,
    checkS3Auth,
    sendS3XmlError,
    createAWSChunkDecoder,
} = require("./util.js");
const {
    saveFileToDisk,
    getUsage,
    getFileStream,
    getBucketByName,
    getBuckets,
    computeFileETag,
    createMultipartUpload,
    writeMultipartPart,
    completeMultipartUpload,
    abortMultipartUpload,
    getMultipartUpload,
    BucketPath,
    BASE_PATH,
    MAX_SIZE,
} = require("./file-manager.js");

const app = express();
const PORT = process.env.PORT || 3001;

const DEFAULT_LINK_TTL_SECONDS = 60 * 60; // 1 hour in seconds (time to live)
const MAX_TTL = 60 * 60 * 24 * 7; // 7 days hard cap

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // Limit each IP to 100 requests per windowMs
    message: { error: "Too many requests, please try again later." },
    standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
    legacyHeaders: false, // Disable the `X-RateLimit-*` headers
});

app.set("trust proxy", 1); // Trust nginx so it can properly identify the client's IP, intead of just forwarding the proxy IP
// Apply rate limiter globally, can also be done to specific routes
app.use(limiter);
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));

// TODO: Make a request logging middleware
app.use(logRequest);

/**
 * POST /upload
 *
 * Expects:
 *   - Header:  Content-Type: application/octet-stream
 *   - Header:  X-Filename: myfile.pdf   (tells us what to name it)
 *   - Header:  X-Bucket: mybucket       (tells us which bucket to save the file in)
 *   - Body:    raw file bytes (the stream)
 *
 * The request body IS the stream — no multipart parsing needed.
 */
app.post("/upload", checkAPIKeyAuth, async (req, res) => {
    const filename = req.headers["x-filename"];

    if (!filename) {
        return res.status(400).json({ error: "Missing X-Filename header" });
    }

    const bucket = req.headers["x-bucket"];

    if (!bucket) {
        return res.status(400).json({ error: "Missing X-Bucket header" });
    }

    if (!req.permissions.write.includes(bucket)) {
        return res.status(403).json({
            error: "Insufficient permissions to write to this bucket",
        });
    }

    try {
        // req itself is a Readable stream — pipe it straight to disk
        const { path: savedPath, filename: savedFilename } =
            await saveFileToDisk(filename, bucket, req);

        res.status(200).json({
            message: "File saved",
            path: savedPath,
            filename: savedFilename,
        });
    } catch (err) {
        console.error("Upload failed:", err);
        if (err.message.includes("Storage limit reached")) {
            return res.status(507).json({ error: err.message }); // 507 Insufficient Storage
        }
        if (err.message.includes("does not exist")) {
            return res.status(404).json({ error: err.message });
        }
        res.status(500).json({ error: "Failed to save file" });
    }
});

app.get("/download", async (req, res) => {
    const hasQueryToken = !!req.query.token;
    //define both bucket and filename variables as null
    let bucket = null;
    let filename = null;
    if (!hasQueryToken) {
        return res.status(400).json({ error: "Missing token query parameter" });
    }
    try {
        const payload = jwt.verify(req.query.token, process.env.JWT_SECRET);

        bucket = payload.bucket;
        filename = payload.filename;
    } catch (err) {
        if (err.name === "TokenExpiredError") {
            return res.status(403).json({ error: "Access link has expired" });
        }
        return res.status(403).json({ error: "Invalid access token" });
    }

    try {
        const { stream, stat } = await getFileStream(bucket, filename);

        res.setHeader("Content-Length", stat.size);
        res.setHeader(
            "Content-Disposition",
            `attachment; filename="${filename}"`,
        );
        // Let the browser infer the MIME type from the filename; explicit types can
        // be added here later if needed (e.g. via the `mime` package).
        res.setHeader("Content-Type", "application/octet-stream");

        stream.on("error", (err) => {
            console.error("Stream error during download:", err);
            // Headers already sent, so we can't send a JSON error — just destroy
            res.destroy(err);
        });

        stream.pipe(res);
    } catch (err) {
        if (err.code === "NOT_FOUND") {
            return res.status(404).json({ error: err.message });
        }
        console.error("Download failed:", err);
        res.status(500).json({ error: "Failed to retrieve file" });
    }
});

app.get("/download/:bucket/:filename", checkAPIKeyAuth, async (req, res) => {
    const { bucket, filename } = req.params;
    if (!req.permissions.read.includes(bucket)) {
        return res.status(403).json({
            error: "Insufficient permissions to read from this bucket",
        });
    }

    try {
        const { stream, stat } = await getFileStream(bucket, filename);

        res.setHeader("Content-Length", stat.size);
        res.setHeader(
            "Content-Disposition",
            `attachment; filename="${filename}"`,
        );
        // Let the browser infer the MIME type from the filename; explicit types can
        // be added here later if needed (e.g. via the `mime` package).
        res.setHeader("Content-Type", "application/octet-stream");

        stream.on("error", (err) => {
            console.error("Stream error during download:", err);
            // Headers already sent, so we can't send a JSON error — just destroy
            res.destroy(err);
        });

        stream.pipe(res);
    } catch (err) {
        if (err.code === "NOT_FOUND") {
            return res.status(404).json({ error: err.message });
        }
        console.error("Download failed:", err);
        res.status(500).json({ error: "Failed to retrieve file" });
    }
});

/**
 * POST /download/:bucket/:filename/link
 *
 * Requires a valid API key with read permission on the bucket.
 * Returns a signed URL that grants time-limited, header-free access to the file.
 *
 * Optional JSON body:
 *   { "expiresInSeconds": 3600 }   — defaults to DEFAULT_LINK_TTL_SECONDS (1 hour)
 *                                    capped at 7 days regardless of what is passed
 */
app.post(
    "/download/:bucket/:filename/link",
    checkAPIKeyAuth,
    async (req, res) => {
        const { bucket, filename } = req.params;

        if (!req.permissions.read.includes(bucket)) {
            return res.status(403).json({
                error: "Insufficient permissions to read from this bucket",
            });
        }

        // Validate the file actually exists before issuing a link for it
        const bucketMetaData = await getBucketByName(bucket);
        if (!bucketMetaData) {
            return res.status(404).json({ error: "Bucket not found" });
        }
        if (!bucketMetaData.files.includes(filename)) {
            return res.status(404).json({ error: "File not found" });
        }
        const requestedTTL = req.body?.expiresInSeconds;
        const ttl = Math.min(
            typeof requestedTTL === "number" && requestedTTL > 0
                ? requestedTTL
                : DEFAULT_LINK_TTL_SECONDS,
            MAX_TTL,
        );

        // Payload binds the token to the exact file — it cannot be reused for anything else
        const payload = { bucket, filename };
        const token = jwt.sign(payload, process.env.JWT_SECRET, {
            expiresIn: ttl,
        });

        const url = `${req.protocol}://${req.get("host")}/download?token=${token}`;

        res.status(200).json({
            url,
            expiresInSeconds: ttl,
            expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
        });
    },
);

app.get("/buckets/:bucket", checkAPIKeyAuth, async (req, res) => {
    const { bucket } = req.params;
    if (!req.permissions.read.includes(bucket)) {
        return res.status(403).json({
            error: "Insufficient permissions to read from this bucket",
        });
    }
    const bucketMetaData = await getBucketByName(bucket);
    if (!bucketMetaData) {
        return res.status(404).json({ error: "Bucket not found" });
    }
    res.status(200).json(bucketMetaData);
});

/**
 * GET /usage
 * Returns current storage usage and remaining capacity.
 */
app.get("/usage", checkAPIKeyAuth, async (req, res) => {
    try {
        const used = await getUsage();
        res.status(200).json({
            usedBytes: used,
            totalBytes: MAX_SIZE,
            availableBytes: MAX_SIZE - used,
        });
    } catch (err) {
        console.error("Usage check failed:", err);
        res.status(500).json({ error: "Failed to retrieve usage" });
    }
});

app.head("/:bucket", checkS3Auth, async (req, res) => {
    const { bucket } = req.params;
    if (!req.permissions.read.includes(bucket)) {
        return res.status(403).end();
    }
    const bucketMetaData = await getBucketByName(bucket);
    if (!bucketMetaData) {
        return res.status(404).end();
    }
    res.status(200).end();
});

// 2. ListObjectsV2 (Get contents of a bucket)
app.get("/:bucket", checkS3Auth, async (req, res) => {
    const { bucket } = req.params;
    if (!req.permissions.read.includes(bucket)) {
        return sendS3XmlError(res, 403, "AccessDenied", "Access Denied");
    }

    const bucketMetaData = await getBucketByName(bucket);
    if (!bucketMetaData) {
        return sendS3XmlError(
            res,
            404,
            "NoSuchBucket",
            "The specified bucket does not exist",
        );
    }

    const prefix = req.query.prefix || "";
    const maxKeys = parseInt(req.query["max-keys"]) || 1000;

    let matchingFiles = bucketMetaData.files;
    if (prefix) {
        matchingFiles = matchingFiles.filter((f) => f.startsWith(prefix));
    }
    const isTruncated = matchingFiles.length > maxKeys;
    const filteredFiles = matchingFiles.slice(0, maxKeys);

    const doc = create({ version: "1.0", encoding: "UTF-8" })
        .ele("ListBucketResult", {
            xmlns: "http://s3.amazonaws.com/doc/2006-03-01/",
        })
        .ele("Name")
        .txt(bucket)
        .up()
        .ele("Prefix")
        .txt(prefix)
        .up()
        .ele("KeyCount")
        .txt(filteredFiles.length.toString())
        .up()
        .ele("MaxKeys")
        .txt(maxKeys.toString())
        .up()
        .ele("IsTruncated")
        .txt(isTruncated ? "true" : "false")
        .up();

    for (const filename of filteredFiles) {
        try {
            const filePath = path.join(
                BASE_PATH,
                path.basename(bucket),
                filename,
            );
            const stat = await fsPromises.stat(filePath);
            doc.ele("Contents")
                .ele("Key")
                .txt(filename)
                .up()
                .ele("LastModified")
                .txt(stat.mtime.toISOString())
                .up()
                .ele("Size")
                .txt(stat.size.toString())
                .up()
                .ele("StorageClass")
                .txt("STANDARD")
                .up()
                .up();
        } catch (err) {
            // File missing from disk but present in metadata; skip
        }
    }

    res.status(200)
        .setHeader("Content-Type", "application/xml")
        .send(doc.end({ prettyPrint: true }));
});

// 3. PutObject (Upload a file) — also handles UploadPart when
//    ?partNumber=N&uploadId=X are present (see multipart upload flow below).
app.put("/:bucket/*splat", checkS3Auth, async (req, res) => {
    const bucket = req.params.bucket;
    const filename = path.basename(req.params.splat.join("/")); // Sanitize to prevent traversal

    if (!req.permissions.write.includes(bucket)) {
        return res.status(403).end();
    }

    // Many S3 clients stream large/unknown-length uploads using
    // aws-chunked signing (x-amz-content-sha256 starting with
    // "STREAMING-"). That body isn't raw file bytes — it's wrapped in
    // per-chunk size/signature framing that must be stripped first, or
    // every upload comes out corrupted.
    const payloadHash = req.headers["x-amz-content-sha256"] || "";
    const sourceStream = payloadHash.startsWith("STREAMING-")
        ? req.pipe(createAWSChunkDecoder())
        : req;

    // UploadPart: part of a multipart upload, not a standalone object.
    if (req.query.partNumber && req.query.uploadId) {
        const partNumber = parseInt(req.query.partNumber, 10);
        try {
            const etag = await writeMultipartPart(
                req.query.uploadId,
                partNumber,
                sourceStream,
            );
            return res.status(200).setHeader("ETag", `"${etag}"`).end();
        } catch (err) {
            if (err.code === "NOT_FOUND") return res.status(404).end();
            console.error("S3 UploadPart error:", err);
            return res.status(500).end();
        }
    }

    const bucketMetaData = await getBucketByName(bucket);
    if (!bucketMetaData) {
        return res.status(404).end();
    }

    try {
        const destPath = path.join(BASE_PATH, path.basename(bucket), filename);
        const writeStream = fs.createWriteStream(destPath);
        const hash = crypto.createHash("md5");

        // Hash chunk by chunk while streaming to disk to avoid memory limits
        sourceStream.on("data", (chunk) => hash.update(chunk));
        await pipeline(sourceStream, writeStream);

        const etag = hash.digest("hex");

        const buckets = getBuckets();
        const index = buckets.findIndex((b) => b.name === bucket);
        if (index !== -1 && !buckets[index].files.includes(filename)) {
            buckets[index].items += 1;
            buckets[index].files.push(filename);
            fs.writeFileSync(
                BucketPath,
                JSON.stringify(buckets, null, 2),
                "utf8",
            );
        }

        res.status(200).setHeader("ETag", `"${etag}"`).end();
    } catch (err) {
        console.error("S3 PutObject error:", err);
        res.status(500).end();
    }
});

/**
 * Multipart upload: initiate + complete.
 * Both use POST /:bucket/<key> — distinguished by query string, matching
 * how S3 itself routes these (?uploads to start, ?uploadId=X to complete).
 */
app.post("/:bucket/*splat", checkS3Auth, async (req, res) => {
    const bucket = req.params.bucket;
    const filename = path.basename(req.params.splat.join("/"));

    if (!req.permissions.write.includes(bucket)) {
        return sendS3XmlError(res, 403, "AccessDenied", "Access Denied");
    }

    // CreateMultipartUpload
    if ("uploads" in req.query) {
        try {
            const uploadId = createMultipartUpload(bucket, filename);
            const doc = create({ version: "1.0", encoding: "UTF-8" })
                .ele("InitiateMultipartUploadResult", {
                    xmlns: "http://s3.amazonaws.com/doc/2006-03-01/",
                })
                .ele("Bucket")
                .txt(bucket)
                .up()
                .ele("Key")
                .txt(filename)
                .up()
                .ele("UploadId")
                .txt(uploadId)
                .up();
            return res
                .status(200)
                .setHeader("Content-Type", "application/xml")
                .send(doc.end({ prettyPrint: true }));
        } catch (err) {
            if (err.code === "NOT_FOUND") {
                return sendS3XmlError(
                    res,
                    404,
                    "NoSuchBucket",
                    "The specified bucket does not exist",
                );
            }
            console.error("S3 CreateMultipartUpload error:", err);
            return sendS3XmlError(res, 500, "InternalError", "Internal Error");
        }
    }

    // CompleteMultipartUpload
    if (req.query.uploadId) {
        const session = getMultipartUpload(req.query.uploadId);
        if (!session) {
            return sendS3XmlError(
                res,
                404,
                "NoSuchUpload",
                "The specified upload does not exist",
            );
        }

        let body = "";
        req.on("data", (chunk) => (body += chunk));
        req.on("end", async () => {
            try {
                // Body looks like:
                // <CompleteMultipartUpload><Part><PartNumber>1</PartNumber>
                // <ETag>"..."</ETag></Part>...</CompleteMultipartUpload>
                const requestedParts = [];
                const partRegex =
                    /<Part>\s*<PartNumber>(\d+)<\/PartNumber>\s*<ETag>"?([a-fA-F0-9]+)"?<\/ETag>\s*<\/Part>/g;
                let m;
                while ((m = partRegex.exec(body)) !== null) {
                    requestedParts.push({
                        partNumber: parseInt(m[1], 10),
                        etag: m[2],
                    });
                }

                const { etag } = await completeMultipartUpload(
                    req.query.uploadId,
                    requestedParts,
                );

                const doc = create({ version: "1.0", encoding: "UTF-8" })
                    .ele("CompleteMultipartUploadResult", {
                        xmlns: "http://s3.amazonaws.com/doc/2006-03-01/",
                    })
                    .ele("Bucket")
                    .txt(bucket)
                    .up()
                    .ele("Key")
                    .txt(filename)
                    .up()
                    .ele("ETag")
                    .txt(`"${etag}"`)
                    .up();
                res.status(200)
                    .setHeader("Content-Type", "application/xml")
                    .send(doc.end({ prettyPrint: true }));
            } catch (err) {
                console.error("S3 CompleteMultipartUpload error:", err);
                sendS3XmlError(
                    res,
                    500,
                    "InternalError",
                    err.message || "Internal Error",
                );
            }
        });
        return;
    }

    return sendS3XmlError(
        res,
        400,
        "InvalidArgument",
        "Missing 'uploads' or 'uploadId' query parameter",
    );
});

// 4. GetObject (Download a file)
app.get("/:bucket/*splat", checkS3Auth, async (req, res) => {
    const bucket = req.params.bucket;
    const filename = path.basename(req.params.splat.join("/"));

    if (!req.permissions.read.includes(bucket)) {
        return res.status(403).end();
    }

    try {
        const { stream, stat, filePath } = await getFileStream(
            bucket,
            filename,
        );
        // Real content MD5, matching what PutObject returned — this is what
        // clients (e.g. a photo app's "already backed up" check) compare
        // against, so it has to be computed the same way on both ends.
        const etag = await computeFileETag(filePath);

        res.setHeader("Content-Length", stat.size);
        res.setHeader("Content-Type", "application/octet-stream");
        res.setHeader("ETag", `"${etag}"`);
        res.setHeader("Last-Modified", stat.mtime.toUTCString());

        stream.pipe(res);
    } catch (err) {
        if (err.code === "NOT_FOUND") return res.status(404).end();
        res.status(500).end();
    }
});

// 5. HeadObject (Retrieve file metadata)
app.head("/:bucket/*splat", checkS3Auth, async (req, res) => {
    const bucket = req.params.bucket;
    const filename = path.basename(req.params.splat.join("/"));

    if (!req.permissions.read.includes(bucket)) {
        return res.status(403).end();
    }

    try {
        const filePath = path.join(BASE_PATH, path.basename(bucket), filename);
        const stat = await fsPromises.stat(filePath);
        const etag = await computeFileETag(filePath);

        res.setHeader("Content-Length", stat.size);
        res.setHeader("Content-Type", "application/octet-stream");
        res.setHeader("ETag", `"${etag}"`);
        res.setHeader("Last-Modified", stat.mtime.toUTCString());
        res.status(200).end();
    } catch (err) {
        res.status(404).end();
    }
});

// 6. DeleteObject (Remove a file) — also handles AbortMultipartUpload when
//    ?uploadId=X is present.
app.delete("/:bucket/*splat", checkS3Auth, async (req, res) => {
    const bucket = req.params.bucket;
    const filename = path.basename(req.params.splat.join("/"));

    if (!req.permissions.write.includes(bucket)) {
        return res.status(403).end();
    }

    if (req.query.uploadId) {
        try {
            await abortMultipartUpload(req.query.uploadId);
        } catch (err) {
            console.error("S3 AbortMultipartUpload error:", err);
        }
        return res.status(204).end();
    }

    try {
        const filePath = path.join(BASE_PATH, path.basename(bucket), filename);
        await fsPromises.unlink(filePath);

        const buckets = getBuckets();
        const index = buckets.findIndex((b) => b.name === bucket);
        if (index !== -1) {
            buckets[index].files = buckets[index].files.filter(
                (f) => f !== filename,
            );
            buckets[index].items = buckets[index].files.length;
            fs.writeFileSync(
                BucketPath,
                JSON.stringify(buckets, null, 2),
                "utf8",
            );
        }
        res.status(204).end();
    } catch (err) {
        // S3 standard returns 204 even if the file was already deleted/not found
        res.status(204).end();
    }
});

app.listen(PORT, () => console.log("File manager is running on port " + PORT));
