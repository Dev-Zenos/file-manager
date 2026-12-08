# File Manager

File Manager is a Node.js service for storing files in named buckets on a local server. It streams uploads and downloads to and from disk, generates temporary download links, and supports a subset of the S3 API.

Use the command-line tool to create buckets and manage API keys. Each key has separate read and write permissions for each bucket.

## Setup

These instructions use Node.js 24 and npm on Linux. Run the commands from the repository root as the account that will run the server.

```sh
npm ci
sudo install -d -m 700 -o "$(id -un)" -g "$(id -gn)" /var/lib/filemanager/storage
```

The CLI and server use the same `JWT_SECRET` to sign and verify tokens. On a fresh install, generate it once and save it in `.env`. Replacing the secret invalidates existing keys and download links.

```sh
umask 077
node -e 'console.log("JWT_SECRET=" + require("node:crypto").randomBytes(32).toString("hex"))' > .env
```

Create a bucket named `documents`, then create a key for it.

```sh
node --env-file=.env admin-cli.js bucket:create
node --env-file=.env admin-cli.js key:create
```

Select `documents` in both permission lists with Space, then press Enter to confirm each list. For the local example, enter `127.0.0.1` at the IP prompt and decline S3 compatibility. Save the token when the CLI displays it. Keep the key ID for revocation and the user ID for listing keys.

Start the server.

```sh
node --env-file=.env server.js
```

The default port is `3001`. Set `PORT` in `.env` to change it. The server listens on all interfaces and trusts one proxy hop. Restrict network access before starting it on a shared host.

**Access and logging:** The CLI records allowed IP addresses, but the server does not enforce them. The request log at `logs/network.log` includes authorization headers and signed URLs. Restrict access to the log and redact credentials before sharing it.

## Upload and download a file

In a second Bash terminal, paste the token at the prompt.

```bash
read -rsp 'API token: ' API_KEY
echo
BASE_URL=http://127.0.0.1:3001

printf 'Hello from File Manager\n' > example.txt
curl -fsS "$BASE_URL/upload" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/octet-stream" \
  -H "X-Bucket: documents" \
  -H "X-Filename: example.txt" \
  --data-binary @example.txt
```

The upload endpoint reads the raw request body. Uploading another file with the same name in the same bucket overwrites the file on disk.

```bash
curl -fsS "$BASE_URL/download/documents/example.txt" \
  -H "Authorization: Bearer $API_KEY" \
  -o downloaded.txt

cmp example.txt downloaded.txt
```

If the files match, `cmp` exits without printing anything.

## Temporary download links

To share a file for ten minutes, request a link with a lifetime of 600 seconds.

```bash
curl -fsS "$BASE_URL/download/documents/example.txt/link" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"expiresInSeconds":600}'
```

Anyone with the returned `url` can download the file until `expiresAt`. Links default to one hour and expire after at most seven days. The server builds the URL from the request host and protocol, so a link generated through `127.0.0.1` only works on the server itself.

## Administration

Run each command with `node --env-file=.env admin-cli.js <command>`.

| Command | Purpose |
| --- | --- |
| `bucket:create` | Create a bucket with a unique name of 2 to 50 characters. |
| `bucket:list` | List buckets and item counts. |
| `key:create` | Issue a key with bucket permissions. |
| `key:list` | Look up keys by user ID. |
| `key:revoke` | Revoke a key by key ID. |
| `usage` | Show storage usage and remaining capacity. |

The server loads bucket metadata at startup. Restart it after creating a bucket through the CLI. You can also inspect a bucket with `GET /buckets/:bucket` or check storage with `GET /usage`. Both routes require a bearer token.

## S3 clients

Choose S3 compatibility during `key:create`. Use the full token as the access key ID and the generated secret as the secret access key. Configure the client for path-style requests, AWS Signature Version 4, and the server's endpoint URL.

The S3 routes support bucket checks, object listing, uploads, downloads, metadata requests, deletes, and multipart uploads. Use flat object names. The server keeps only the final path component, so `reports/june.pdf` and `invoices/june.pdf` refer to the same file within a bucket.

## Storage

File data lives in `/var/lib/filemanager/storage`. The storage path and 100 GiB capacity setting are defined in [file-manager.js](file-manager.js). Back up the storage directory together with `secure/buckets.json`, `secure/api-keys.json`, and `.env`. The key file contains S3 secrets.

Multipart uploads use the `.multipart` directory under the storage path. The server tracks active uploads in memory, so interrupted uploads must start over after a restart.
