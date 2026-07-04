#!/usr/bin/env node
/**
 * admin-cli.js — Admin CLI for the file server
 *
 * Must be run on the server (reads/writes the same ./secure/ files the server uses).
 * Requires JWT_SECRET in a .env file or the environment.
 *
 * Usage:
 *   node admin-cli.js <command>
 *
 * Commands:
 *   key:create      Create a new API key (interactive prompts)
 *   key:revoke      Revoke an API key by keyId
 *   key:list        List all keys for a userId
 *   bucket:create   Create a new bucket
 *   bucket:list     List all buckets with file counts
 *   usage           Show total storage usage
 *   help            Show this message
 *
 * Dependencies (add to package.json):
 *   chalk@4       — terminal colors  (CJS-compatible)
 *   inquirer@9    — interactive prompts / checkbox selects  (CJS-compatible)
 */

const readline = require("readline");
const crypto = require("crypto");
const chalk = require("chalk");
const { input, checkbox, confirm } = require("@inquirer/prompts");

const {
    createAPIKey,
    revokeAPIKey,
    getAPIKeysByUserId,
} = require("./authenticator.js");
const {
    createBucket,
    getBuckets,
    getUsage,
    MAX_SIZE,
} = require("./file-manager.js");

// ─── Theme helpers ────────────────────────────────────────────────────────────

const c = {
    header: (s) => chalk.bold.cyan(s),
    label: (s) => chalk.dim(s),
    value: (s) => chalk.white(s),
    success: (s) => chalk.green(s),
    error: (s) => chalk.red(s),
    warn: (s) => chalk.yellow(s),
    token: (s) => chalk.bold.yellow(s),
    muted: (s) => chalk.gray(s),
    hint: (s) => chalk.cyan(s),
};

// ─── Guards ───────────────────────────────────────────────────────────────────

if (!process.env.JWT_SECRET) {
    console.error(c.error("\n  JWT_SECRET is not set."));
    console.error(
        c.muted("  Create a .env file with:  JWT_SECRET=<your-secret>\n"),
    );
    process.exit(1);
}

// ─── readline (used only for plain text prompts that don't need inquirer) ─────

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
});

/** Prompts the user and returns their trimmed input. */
function prompt(question) {
    return new Promise((resolve) =>
        rl.question(question, (ans) => resolve(ans.trim())),
    );
}

/** Prompts until the user gives a non-empty answer. */
async function promptRequired(question) {
    while (true) {
        const ans = await prompt(question);
        if (ans) return ans;
        console.log(c.warn("    (required — please enter a value)"));
    }
}

// ─── Utilities ────────────────────────────────────────────────────────────────

function formatBytes(bytes) {
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return `${(bytes / Math.pow(1024, i)).toFixed(2)} ${units[i]}`;
}

function parseList(raw) {
    return raw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
}

/** Renders an array of objects as a plain-text table with colored headers. */
function printTable(rows) {
    if (!rows.length) {
        console.log(c.muted("  (none)\n"));
        return;
    }
    const keys = Object.keys(rows[0]);
    const widths = keys.map((k) =>
        Math.max(k.length, ...rows.map((r) => String(r[k] ?? "").length)),
    );
    const hr = widths.map((w) => "─".repeat(w + 2)).join("┼");
    const header = keys.map((k, i) => ` ${k.padEnd(widths[i])} `).join("│");

    console.log(c.muted(`┌${hr.replace(/┼/g, "┬")}┐`));
    console.log(c.muted("│") + c.header(header) + c.muted("│"));
    console.log(c.muted(`├${hr}┤`));
    for (const row of rows) {
        const cells = keys
            .map((k, i) => ` ${String(row[k] ?? "").padEnd(widths[i])} `)
            .join(c.muted("│"));
        console.log(c.muted("│") + cells + c.muted("│"));
    }
    console.log(c.muted(`└${hr.replace(/┼/g, "┴")}┘\n`));
}

/** Pauses readline so inquirer can take over stdin, then resumes it. */
function pauseRL() {
    rl.pause();
}
function resumeRL() {
    rl.resume();
}

// ─── Commands ─────────────────────────────────────────────────────────────────

async function cmdKeyCreate() {
    console.log(
        c.header(
            "\n── Create API Key ──────────────────────────────────────────",
        ),
    );

    const user = await promptRequired(c.hint("  Username: "));
    const userId = crypto.randomUUID();
    const keyId = crypto.randomUUID();

    // ── Bucket selects ──────────────────────────────────────────────────────
    const bucketNames = getBuckets().map((b) => b.name);

    let read = [];
    let write = [];

    if (bucketNames.length === 0) {
        console.log(
            c.warn("\n  No buckets exist yet — permissions will be empty."),
        );
    } else {
        console.log(
            c.muted(
                "\n  Select bucket permissions (Space to toggle, Enter to confirm)",
            ),
        );

        pauseRL();

        read = await checkbox({
            message: "Read buckets:",
            choices: bucketNames.map((name) => ({ name, value: name })),
        });

        write = await checkbox({
            message: "Write buckets:",
            choices: bucketNames.map((name) => ({ name, value: name })),
        });

        resumeRL();
    }

    // ── IP allowlist ────────────────────────────────────────────────────────
    console.log(
        c.muted(
            "\n  Allowed IPs — comma-separated IPv4/IPv6, or 0.0.0.0/0 for all.",
        ),
    );
    const ipRaw = await promptRequired(c.hint("  Allowed IPs: "));
    const allowedIPs = parseList(ipRaw);
    const createdAt = Date.now();

    if (!allowedIPs.length) {
        console.error(c.error("\n  At least one allowed IP is required.\n"));
        return;
    }

    pauseRL();
    const s3Compatible = await confirm({
        message: "Would you like this key to be S3 compatible?",
        default: false,
    });
    resumeRL();

    if (!s3Compatible) {
        console.log(c.warn(" Generating a standard key.\n"));
    } else {
        console.log(c.success("  Generating an S3 compatible key.\n"));
    }

    try {
        const { apiKey: token, secretKey } = createAPIKey(
            {
                user,
                userId,
                keyId,
                permissions: { read, write },
                allowedIPs,
                createdAt,
            },
            s3Compatible,
        );

        console.log(c.success("\n  API key created."));
        console.log(`  ${c.label("User   ")} : ${c.value(user)}`);
        console.log(`  ${c.label("UserId ")} : ${c.value(userId)}`);
        console.log(`  ${c.label("KeyId  ")} : ${c.value(keyId)}`);
        console.log(
            `  ${c.label("Read   ")} : ${c.value(read.length ? read.join(", ") : "(none)")}`,
        );
        console.log(
            `  ${c.label("Write  ")} : ${c.value(write.length ? write.join(", ") : "(none)")}`,
        );
        console.log(
            `  ${c.label("IPs    ")} : ${c.value(allowedIPs.join(", "))}`,
        );
        console.log(
            c.muted(
                "\n  ┌─ TOKEN (copy now — shown only once) ──────────────────────────",
            ),
        );
        console.log(`  ${c.muted("│")}  ${c.token(token)}`);
        console.log(
            c.muted(
                "  └───────────────────────────────────────────────────────────────\n",
            ),
        );
        if (secretKey) {
            console.log(
                c.muted(
                    "\n  ┌─ SECRET KEY (copy now — shown only once) ──────────────────────────",
                ),
            );
            console.log(`  ${c.muted("│")}  ${c.token(secretKey)}`);
            console.log(
                c.muted(
                    "  └───────────────────────────────────────────────────────────────\n",
                ),
            );
        }
    } catch (err) {
        console.error(c.error(`\n  Failed to create key: ${err.message}\n`));
    }
}

async function cmdKeyRevoke() {
    console.log(
        c.header(
            "\n── Revoke API Key ──────────────────────────────────────────",
        ),
    );

    const keyId = await promptRequired(c.hint("  KeyId to revoke: "));

    pauseRL();
    const confirmed = await confirm({
        message: `Revoke "${keyId}"? This cannot be undone.`,
        default: false,
    });
    resumeRL();

    if (!confirmed) {
        console.log(c.warn("  Aborted.\n"));
        return;
    }

    const ok = revokeAPIKey(keyId);
    if (ok) {
        console.log(c.success(`\n  Key ${keyId} has been revoked.\n`));
    } else {
        console.error(c.error(`\n  Key not found: ${keyId}\n`));
    }
}

async function cmdKeyList() {
    console.log(
        c.header(
            "\n── List API Keys ───────────────────────────────────────────",
        ),
    );

    const userId = await promptRequired(c.hint("  UserId: "));
    const keys = getAPIKeysByUserId(userId);

    if (!keys.length) {
        console.log(c.warn(`\n  No keys found for userId "${userId}".\n`));
        return;
    }

    console.log(`\n  ${c.label("Keys for")} ${c.value(userId)}:\n`);
    printTable(
        keys.map((k) => ({
            keyId: k.keyId,
            prefix: k.prefix,
            revoked: k.isRevoked ? "YES" : "no",
            createdAt: new Date(k.createdAt).toISOString(),
        })),
    );
}

async function cmdBucketCreate() {
    console.log(
        c.header(
            "\n── Create Bucket ───────────────────────────────────────────",
        ),
    );

    const existingNames = new Set(getBuckets().map((b) => b.name));

    let name;
    while (true) {
        name = await promptRequired(c.hint("  Bucket name (2-50 chars): "));
        if (name.length < 2 || name.length > 50) {
            console.log(c.warn("  Name must be between 2 and 50 characters."));
            continue;
        }
        if (existingNames.has(name)) {
            console.log(c.warn(`  A bucket named "${name}" already exists.`));
            continue;
        }
        break;
    }

    const bucket = {
        id: crypto.randomUUID(),
        name,
        items: 0,
        files: [],
        createdAt: Date.now(),
    };

    try {
        const created = createBucket(bucket);
        console.log(c.success("\n  Bucket created."));
        console.log(`  ${c.label("ID     ")} : ${c.value(created.id)}`);
        console.log(`  ${c.label("Name   ")} : ${c.value(created.name)}`);
        console.log(
            `  ${c.label("Created")} : ${c.value(new Date(created.createdAt).toISOString())}\n`,
        );
    } catch (err) {
        console.error(c.error(`\n  Failed: ${err.message}\n`));
    }
}

async function cmdBucketList() {
    console.log(
        c.header(
            "\n── Buckets ─────────────────────────────────────────────────\n",
        ),
    );

    const all = getBuckets();
    if (!all.length) {
        console.log(c.warn("  No buckets found.\n"));
        return;
    }

    printTable(
        all.map((b) => ({
            id: b.id,
            name: b.name,
            files: b.items,
            createdAt: new Date(b.createdAt).toISOString(),
        })),
    );
}

async function cmdUsage() {
    console.log(
        c.header(
            "\n── Storage Usage ───────────────────────────────────────────\n",
        ),
    );
    try {
        const used = await getUsage();
        const available = MAX_SIZE - used;
        const pct = ((used / MAX_SIZE) * 100).toFixed(1);

        const BAR_WIDTH = 42;
        const filled = Math.round((used / MAX_SIZE) * BAR_WIDTH);
        const bar =
            chalk.cyan("█".repeat(filled)) +
            chalk.gray("░".repeat(BAR_WIDTH - filled));

        // Color the usage line red when >90%, yellow when >70%, green otherwise
        const usageColor =
            used / MAX_SIZE > 0.9
                ? c.error
                : used / MAX_SIZE > 0.7
                  ? c.warn
                  : c.success;

        console.log(
            `  ${c.label("Used     ")} : ${usageColor(`${formatBytes(used)} (${pct}%)`)}`,
        );
        console.log(
            `  ${c.label("Available")} : ${c.value(formatBytes(available))}`,
        );
        console.log(
            `  ${c.label("Total    ")} : ${c.value(formatBytes(MAX_SIZE))}`,
        );
        console.log(`\n  [${bar}] ${usageColor(`${pct}%`)}\n`);
    } catch (err) {
        console.error(c.error(`\n  Failed to fetch usage: ${err.message}\n`));
    }
}

function printHelp() {
    console.log(`
${c.header("Usage:")} node admin-cli.js ${c.hint("<command>")}

${c.header("Commands:")}
  ${c.hint("key:create")}      Create a new API key (interactive)
  ${c.hint("key:revoke")}      Revoke an API key by keyId
  ${c.hint("key:list")}        List all keys for a given userId
  ${c.hint("bucket:create")}   Create a new bucket
  ${c.hint("bucket:list")}     List all buckets
  ${c.hint("usage")}           Show current storage usage
  ${c.hint("help")}            Show this message
`);
}

// ─── Entry point ──────────────────────────────────────────────────────────────

async function main() {
    const command = process.argv[2];

    switch (command) {
        case "key:create":
            await cmdKeyCreate();
            break;
        case "key:revoke":
            await cmdKeyRevoke();
            break;
        case "key:list":
            await cmdKeyList();
            break;
        case "bucket:create":
            await cmdBucketCreate();
            break;
        case "bucket:list":
            await cmdBucketList();
            break;
        case "usage":
            await cmdUsage();
            break;
        case "help":
        case "--help":
        case "-h":
        case undefined:
            printHelp();
            break;
        default:
            console.error(c.error(`\n  Unknown command: "${command}"`));
            printHelp();
            process.exit(1);
    }

    rl.close();
}

main().catch((err) => {
    console.error(c.error("\n  Unexpected error:"), err);
    rl.close();
    process.exit(1);
});
