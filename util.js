const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const { getAPIKeyByKeyId } = require("./authenticator.js");

const logFilePath = "./logs/network.log";

// Ensure log directory exists on startup
fs.mkdirSync(path.dirname(logFilePath), { recursive: true });

function logRequest(req, res, next) {
    const requestId = crypto.randomUUID();
    const startTime = Date.now();

    const logEntry = {
        requestId,
        timestamp: new Date().toISOString(),
        method: req.method,
        url: req.url,
        ip: req.ip || req.socket?.remoteAddress,
        userAgent: req.headers["user-agent"],
        params: req.params,
        query: req.query,
        headers: req.headers,
        body: req.body ?? null,
    };

    // Log when the response finishes so we can capture status + duration
    res.on("finish", () => {
        const fullEntry = {
            ...logEntry,
            status: res.statusCode,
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
        // if (!decoded.allowedIPs.includes(req.ip || req.socket?.remoteAddress)) {
        //     return res.status(401).json({ error: "Unauthorized" });
        // }
        req.permissions = decoded.permissions;
    } catch (error) {
        console.error("[auth] Failed to verify API key:", error);
        return res.status(401).json({ error: "Unauthorized" });
    }
    next();
}

module.exports = { logRequest, checkAPIKeyAuth };
