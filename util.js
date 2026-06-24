const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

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

module.exports = { logRequest };
