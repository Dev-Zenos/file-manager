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
  createdAt: z.number().positive(),
});

// BUG FIX: `calculateSize` was called in getUsage() but never defined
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

function doesBucketExist(name) {
  return buckets.some((bucket) => bucket.name === name);
}

/**
 * Saves a readable stream to disk under BASE_PATH/<bucket>/<filename>.
 * Enforces the MAX_SIZE cap before writing.
 * @param {string} filename  - the name to save the file as
 * @param {string} bucket - the name of the bucket to save the file in
 * @param {stream.Readable} readableStream - the incoming data stream
 */
async function saveFileToDisk(filename, bucket, readableStream) {
  if (!doesBucketExist(bucket)) {
    throw new Error(`Bucket "${bucket}" does not exist.`);
  }

  const currentUsage = await getUsage();
  if (currentUsage >= MAX_SIZE) {
    throw new Error("Storage limit reached. Cannot accept new files.");
  }

  // Sanitize filename to prevent path traversal (e.g. "../../etc/passwd")
  const safeName = path.basename(filename);
  const bucketDir = path.join(BASE_PATH, bucket);

  await fsPromises.mkdir(bucketDir, { recursive: true });

  const destPath = path.join(bucketDir, safeName);
  const writeStream = fs.createWriteStream(destPath);

  await pipeline(readableStream, writeStream);

  return destPath;
}

module.exports = {
  createBucket,
  getBuckets,
  getBucketById,
  getUsage,
  saveFileToDisk,
  MAX_SIZE,
};
