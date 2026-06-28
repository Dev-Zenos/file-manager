/* Roadmap
    - Allocate explicitly 100GB of storage (for now), along with endpoints to return the current usage and available space.
    - All files should be stored permanently, and maybe in the future have a parameter to specify the time for temp storage along with automated cleanup 
    - Have it organized in buckets, similar to AWS S3. 
    - Access control and authentication should be strictly managed with API keys with explicit access for specific actions and buckets and allowed ips (IE no blanket admin keys). 
    - Clear logging of all operations, ensuring to log the time, user/api key, and the action. 
    - Access links to files will have a default expiration time, with a parameter for longer acess but once access expires, return error code 403
    - Look into backup methods, as current server is unreliable and prone to complete shutdowns frequently, + data is on harddrive.    
*/

const express = require("express");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");

const { logRequest, checkAPIKeyAuth } = require("./util.js");
const {
    saveFileToDisk,
    getUsage,
    getFileStream,
    getBucketByName,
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

app.listen(PORT, () => console.log("File manager running on port " + PORT));
