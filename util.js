const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { Transform } = require("stream");

const { create } = require("xmlbuilder2");

const { getAPIKeyByKeyId } = require("./authenticator.js");

const logFilePath = "./logs/network.log";

fs.mkdirSync(path.dirname(logFilePath), { recursive: true }); // Ensure log directory exists on startup

function logRequest(req, res, next) {
    const requestId = crypto.randomUUID();
    const startTime = Date.now();

    const logEntry = {
        requestId,
        timestamp: new Date().toISOString(),
        method: req.method,
        url: req.originalUrl || req.url,
        ip: req.ip || req.socket?.remoteAddress,
        userAgent: req.headers["user-agent"],
        params: req.params,
        query: req.query,
        headers: req.headers,
        body: req.body ?? null,
    };

    res.on("finish", () => {
        const fullEntry = {
            ...logEntry,
            routePath: req.route?.path || "unknown",
            status: res.statusCode,
            statusMessage: res.statusMessage,
            contentLength: res.get("Content-Length") || 0,
            contentType: res.get("Content-Type") || "unknown",
            durationMs: Date.now() - startTime,
        };

        try {
            fs.appendFileSync(logFilePath, JSON.stringify(fullEntry) + "\n");
        } catch (err) {
            console.error("[logger] Failed to write log entry:", err);
        }
    });

    next();
}

function checkAPIKeyAuth(req, res, next) {
    if (!req.headers.authorization) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const token = req.headers.authorization.split(" ")[1]; // Structure is `Bearer <token>`
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.apiKey = decoded;

        const apiKey = getAPIKeyByKeyId(decoded.keyId);
        if (!apiKey || apiKey.isRevoked) {
            return res.status(401).json({ error: "Unauthorized" });
        }
        // const clientIP = req.ip || req.socket?.remoteAddress;
        // if (!ipAllowed(clientIP, decoded.allowedIPs)) {
        //     return res.status(401).json({ error: "Unauthorized" });
        // }
        req.permissions = decoded.permissions;
    } catch (error) {
        console.error("[auth] Failed to verify API key:", error);
        return res.status(401).json({ error: "Unauthorized" });
    }
    next();
}

function checkS3Auth(req, res, next) {
    if (!req.headers.authorization || !req.headers["x-amz-date"]) {
        return sendS3XmlError(res, 403, "AccessDenied", "Access Denied");
    }

    const authHeader = req.headers.authorization;

    const match = authHeader.match(
        /Credential=(.+?)\/(.+?),\s*SignedHeaders=(.+?),\s*Signature=(.+)/,
    );
    if (!match) {
        return sendS3XmlError(
            res,
            400,
            "InvalidArgument",
            "Authorization header is malformed.",
        );
    }

    const [_, accessKeyId, credentialScope, signedHeadersStr, providedSignature] = match; // prettier-ignore
    console.log(
        accessKeyId,
        credentialScope,
        signedHeadersStr,
        providedSignature,
    );

    const requestDateStr = req.headers["x-amz-date"];
    console.log(requestDateStr);
    const requestTime = parseAMZDate(requestDateStr);
    const currentTime = Date.now();

    // Check if the request is allowed within the 5-minute tolerance window
    if (Math.abs(currentTime - requestTime) > 5 * 60 * 1000) {
        const requestId = crypto.randomBytes(8).toString("hex").toUpperCase();
        const hostId = crypto.randomBytes(32).toString("base64");

        // AWS SDKs look for this specific time format to calculate the skew
        const serverTimeISO = new Date(currentTime).toISOString();

        // prettier-ignore
        const xmlResponse = create({ version: '1.0', encoding: 'UTF-8' })
            .ele('Error')
                .ele('Code').txt('RequestTimeTooSkewed').up()
                .ele('Message').txt('The difference between the request time and the current time is too large.').up()
                .ele('ServerTime').txt(serverTimeISO).up() // Crucial for this specific error
                .ele('MaxAllowedSkewMilliseconds').txt('300000').up() // Optional, but helpful
                .ele('RequestId').txt(requestId).up()
                .ele('HostId').txt(hostId).up()
            .up()
            .end({ prettyPrint: true });

        return res
            .status(403)
            .setHeader("Content-Type", "application/xml")
            .send(xmlResponse);
    }

    let decoded;
    try {
        decoded = jwt.verify(accessKeyId, process.env.JWT_SECRET);
    } catch (err) {
        return sendS3XmlError(res, 403, "AccessDenied", "Access Denied");
    }

    const keyInfo = getAPIKeyByKeyId(decoded.keyId);
    if (!keyInfo || keyInfo.isRevoked) {
        return sendS3XmlError(res, 403, "AccessDenied", "Access Denied");
    }
    // const clientIP = req.ip || req.socket?.remoteAddress;
    // if (!ipAllowed(clientIP, decoded.allowedIPs)) {
    //     return sendS3XmlError(res, 403, "AccessDenied", "Access Denied");
    // }
    req.permissions = decoded.permissions;
    if (!keyInfo || !keyInfo.isS3Compatible) {
        return sendS3XmlError(
            res,
            403,
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist in our records.",
            accessKeyId,
        );
    }
    const secretKey = keyInfo.secretKey;

    // -x-x-x-x-Start of SigV4 Hash Calculation-x-x-x-x-

    // prettier-ignore
    const payloadHash = req.headers['x-amz-content-sha256'] || 'UNSIGNED-PAYLOAD';

    const canonicalQueryString = buildCanonicalQueryString(req.query);
    const canonicalHeaders = buildCanonicalHeaders(
        req,
        signedHeadersStr.split(";"),
    );

    // Normalize URI path properly
    const canonicalUri = req.path
        .replace(/\/{2,}/g, "/")
        .split("/")
        .map(awsURLEncode)
        .join("/")
        .replace(/^([^\/])/, "/$1");

    const canonicalRequest = [
        req.method,
        canonicalUri,
        canonicalQueryString,
        canonicalHeaders,
        signedHeadersStr,
        payloadHash,
    ].join("\n");

    // Rebuild String to Sign
    const canonicalHash = crypto
        .createHash("sha256")
        .update(canonicalRequest)
        .digest("hex");
    const stringToSign = [
        "AWS4-HMAC-SHA256",
        requestDateStr,
        credentialScope,
        canonicalHash,
    ].join("\n");

    const dateStamp = requestDateStr.substring(0, 8); // YYYYMMDD
    const [x, region, service] = credentialScope.split("/");

    const signingKey = getSignatureKey(secretKey, dateStamp, region, service);
    const expectedSignature = crypto
        .createHmac("sha256", signingKey)
        .update(stringToSign)
        .digest("hex");

    const providedSigBuffer = Buffer.from(providedSignature, "utf8");
    const expectedSigBuffer = Buffer.from(expectedSignature, "utf8");

    if (
        providedSigBuffer.length !== expectedSigBuffer.length ||
        !crypto.timingSafeEqual(providedSigBuffer, expectedSigBuffer)
    ) {
        return sendS3XmlError(
            res,
            403,
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided.",
        );
    }

    // Authentication successful
    next();
}

// Convert string (thats in ISO 8601 Basic Format: YYYYMMDDThhmmss) to ISO 8601 Extended format (YYYY-MM-DDThh:mm:ss) than put that into a date object
function parseAMZDate(dateStr) {
    let ExtendedFormat =
        dateStr.slice(0, 4) + // Years
        "-" +
        dateStr.slice(4, 6) + // Months
        "-" +
        dateStr.slice(6, 9) + // Days and T seperator
        dateStr.slice(9, 11) + // Hours
        ":" +
        dateStr.slice(11, 13) + // Minutes
        ":" +
        dateStr.slice(13, 15) + // Seconds
        (dateStr.length > 15 ? dateStr.slice(15) : "Z"); // Timezone
    return Date.parse(ExtendedFormat);
}

// prettier-ignore
function getSignatureKey(key, dateStamp, regionName, serviceName) {
    const kDate = crypto.createHmac('sha256', "AWS4" + key).update(dateStamp).digest();
    const kRegion = crypto.createHmac('sha256', kDate).update(regionName).digest();
    const kService = crypto.createHmac('sha256', kRegion).update(serviceName).digest();
    const kSigning = crypto.createHmac('sha256', kService).update("aws4_request").digest();
    return kSigning;
}

function awsURLEncode(str) {
    return encodeURIComponent(str)
        .replace(/[!'()*]/g, function (c) {
            return "%" + c.charCodeAt(0).toString(16).toUpperCase();
        })
        .replace(/%40/g, "@"); // Workaround for Macshot unencoded '@'
}

function buildCanonicalQueryString(queryObj) {
    if (!queryObj || Object.keys(queryObj).length === 0) return "";
    // Repeated query params (?tag=a&tag=b) come back from Express as arrays —
    // AWS's canonical form wants each key/value pair listed separately, all
    // sorted together, not the array flattened into one encoded value.
    const pairs = [];
    for (const key of Object.keys(queryObj)) {
        const raw = queryObj[key];
        const values = Array.isArray(raw) ? raw : [raw];
        for (const v of values) {
            pairs.push(`${awsURLEncode(key)}=${awsURLEncode(String(v ?? ""))}`);
        }
    }
    return pairs.sort().join("&");
}

function buildCanonicalHeaders(req, signedHeadersArray) {
    // 1. Loop through the array of header keys the client signed
    const headersBlock = signedHeadersArray.map((headerName) => {
        const lowerName = headerName.toLowerCase().trim();

        // Express automatically lowercases incoming header keys in req.headers
        let value = req.headers[lowerName] || "";

        // 2. Clean up the value: trim edges and collapse internal sequential spaces
        if (typeof value === "string") {
            value = value.trim().replace(/\s+/g, " ");
        }

        // 3. Return the key-value pair in 'key:value\n' format
        return `${lowerName}:${value}\n`;
    });

    // 4. Join them together into a single cohesive string block
    return headersBlock.join("");
}

// ─── aws-chunked decoding ───────────────────────────────────────────────────

/**
 * Strips AWS `aws-chunked` streaming-signature framing from an S3 upload
 * body, yielding just the raw file bytes.
 *
 * SDKs commonly sign large or stream-sourced uploads with
 * `x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (or the
 * trailer-checksum variants). In that mode the wire body isn't the file
 * itself — it's wrapped chunk-by-chunk as:
 *
 *   <hex-chunk-size>[;chunk-signature=<sig>]\r\n
 *   <chunk-data>\r\n
 *   ... (repeated) ...
 *   0;chunk-signature=<final-sig>\r\n
 *   \r\n
 *
 * Writing that straight to disk saves the framing bytes as part of the
 * "file", corrupting it. This transform removes the framing.
 *
 * Note: this only strips framing, it does not re-verify each chunk's
 * individual signature — the top-level SigV4 signature already confirms
 * the request was built with the correct secret key.
 */
function createAWSChunkDecoder() {
    let buffer = Buffer.alloc(0);
    let state = "size"; // "size" | "data" | "done"
    let remainingInChunk = 0;

    return new Transform({
        transform(chunk, _encoding, callback) {
            buffer = Buffer.concat([buffer, chunk]);
            try {
                while (state !== "done") {
                    if (state === "size") {
                        const idx = buffer.indexOf("\r\n");
                        if (idx === -1) break; // wait for more data
                        const line = buffer.slice(0, idx).toString("utf8");
                        buffer = buffer.slice(idx + 2);

                        const sizeHex = line.split(";")[0].trim();
                        const size = parseInt(sizeHex, 16);
                        if (Number.isNaN(size)) {
                            return callback(
                                new Error(
                                    `Invalid aws-chunked size: "${sizeHex}"`,
                                ),
                            );
                        }
                        if (size === 0) {
                            state = "done"; // ignore any trailers + final CRLF
                            break;
                        }
                        remainingInChunk = size;
                        state = "data";
                    }

                    if (state === "data") {
                        // +2 accounts for the trailing \r\n after chunk data
                        if (buffer.length < remainingInChunk + 2) break;
                        this.push(buffer.slice(0, remainingInChunk));
                        buffer = buffer.slice(remainingInChunk + 2);
                        state = "size";
                    }
                }
                callback();
            } catch (err) {
                callback(err);
            }
        },
    });
}

function sendS3XmlError(res, status, code, message, extraKey = null) {
    const requestId = crypto.randomBytes(8).toString("hex").toUpperCase();
    const hostId = crypto.randomBytes(32).toString("base64");

    // prettier-ignore
    const doc = create({ version: "1.0", encoding: "UTF-8" }).ele('Error')
        .ele('Code').txt(code).up()
        .ele('Message').txt(message).up();

    if (extraKey) {
        doc.ele("AWSAccessKeyId").txt(extraKey).up();
    }

    // prettier-ignore
    doc.ele('RequestId').txt(requestId).up()
       .ele('HostId').txt(hostId).up().up();

    return res
        .status(status)
        .setHeader("Content-Type", "application/xml")
        .send(doc.end({ prettyPrint: true }));
}

module.exports = {
    logRequest,
    checkAPIKeyAuth,
    checkS3Auth,
    sendS3XmlError,
    createAWSChunkDecoder,
};
