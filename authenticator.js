const jwt = require("jsonwebtoken");
const z = require("zod");
const crypto = require("crypto");
const path = require("path");

const apiKeyPath = "./secure/api-keys.json";

const APIKeyRequestSchema = z.object({
  user: z.string(),
  userId: z.string().uuid(),
  keyId: z.string().uuid(),
  permissions: z.object({
    read: z.array(z.string()),
    write: z.array(z.string()),
  }),
  allowedIPs: z.array(z.string().ip()),
  timestamp: z.number().positive(),
});

function createAPIKey(apiKeyRequest) {
  const validated = APIKeyRequestSchema.safeParse(apiKeyRequest);
  if (validated.success) {
    let token = jwt.sign(validated.data, process.env.JWT_SECRET);
    // Write to the api key file just the prefix, keyId, userId,and isRevoked bool
    let obj = {
      keyId: validated.data.keyId,
      userId: validated.data.userId,
      prefix: token.substring(0, 8),
      isRevoked: false,
      timestamp: validated.data.timestamp,
    };

    saveAPIKey(obj);

    return token;
  } else {
    throw new Error(
      "Invalid API key parameters: " + JSON.stringify(validated.error),
    );
  }
}

function saveAPIKey(apiKey) {
  let keysArray = [];

  const dir = path.dirname(apiKeyPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  if (fs.existsSync(apiKeyPath)) {
    try {
      const fileData = fs.readFileSync(apiKeyPath, "utf8");
      // If the file is empty, JSON.parse fails, so we fallback to []
      keysArray = fileData ? JSON.parse(fileData) : [];
    } catch (error) {
      console.error("Error reading or parsing JSON file:", error);
      keysArray = [];
    }
  }

  keysArray.push(newKeyObj);

  fs.writeFileSync(apiKeyPath, JSON.stringify(keysArray, null, 2), "utf8");
}

function revokeAPIKey(keyId) {
  if (!fs.existsSync(apiKeyPath)) {
    return false;
  }

  try {
    const fileData = fs.readFileSync(apiKeyPath, "utf8");
    const keysArray = JSON.parse(fileData);

    const keyIndex = keysArray.findIndex((item) => item.keyId === keyId);
    if (keyIndex === -1) {
      return false;
    }

    keysArray[keyIndex].isRevoked = true;
    fs.writeFileSync(apiKeyPath, JSON.stringify(keysArray, null, 2), "utf8");
    return true;
  } catch (error) {
    console.error("Error revoking API key:", error);
    return false;
  }
}

function getAPIKeyByKeyId(keyId) {
  if (!fs.existsSync(apiKeyPath)) {
    return null;
  }

  try {
    const fileData = fs.readFileSync(apiKeyPath, "utf8");
    const keysArray = JSON.parse(fileData);

    const foundKey = keysArray.find((item) => item.keyId === keyId);

    return foundKey || null;
  } catch (error) {
    console.error("Error reading keys array:", error);
    return null;
  }
}

function getAPIKeysByUserId(userId) {
  if (!fs.existsSync(apiKeyPath)) {
    return [];
  }
  try {
    const fileData = fs.readFileSync(apiKeyPath, "utf8");
    const keysArray = JSON.parse(fileData);

    const foundKeys = keysArray.filter((item) => item.userId === userId);

    return foundKeys;
  } catch (error) {
    console.error("Error reading keys array:", error);
    return [];
  }
}
