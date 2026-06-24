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
const { logRequest } = require("./util.js");

const app = express();
const PORT = process.env.PORT || 3000;

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per windowMs
  message: { error: "Too many requests, please try again later." },
  standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
  legacyHeaders: false, // Disable the `X-RateLimit-*` headers
});

// Apply rate limiter globally, can also be done to specific routes
app.use(limiter);
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));

// TODO: Make a request logging middleware
app.use(logRequest);
