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
const { logRequest, checkAPIKeyAuth } = require("./util.js");
const { saveFileToDisk } = require("./file-manager.js");

const app = express();
const PORT = process.env.PORT || 3000;

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per windowMs
  message: { error: "Too many requests, please try again later." },
  standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
  legacyHeaders: false, // Disable the `X-RateLimit-*` headers
});

app.set("trust proxy", true); // Trust nginx so it can properly identify the client's IP, intead of just forwarding the proxy IP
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
    return res
      .status(403)
      .json({ error: "Insufficient permissions to write to this bucket" });
  }

  try {
    // req itself is a Readable stream — pipe it straight to disk
    const savedPath = await saveFileToDisk(filename, bucket, req);

    res.status(200).json({ message: "File saved", path: savedPath });
  } catch (err) {
    console.error("Upload failed:", err);
    res.status(500).json({ error: "Failed to save file" });
  }
});

app.listen(3000, () => console.log("File manager running on port 3000"));
