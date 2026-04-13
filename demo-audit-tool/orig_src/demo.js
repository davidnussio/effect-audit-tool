/**
 * demo-2-api-gateway.js
 * API Gateway middleware — contains subtle injection, SSRF,
 * prototype pollution, and ReDoS vulnerabilities.
 */

const http = require("http");
const https = require("https");
const { URL } = require("url");
const crypto = require("crypto");
const vm = require("vm");

// ─── Config Store ───────────────────────────────────────────

const defaultConfig = {
  rateLimit: 100,
  timeout: 5000,
  allowedOrigins: ["https://app.example.com"],
  features: {},
};

/**
 * BUG 1: Prototype Pollution via recursive merge.
 * If an attacker sends JSON with "__proto__" or "constructor.prototype"
 * keys, they can inject properties into Object.prototype, affecting
 * all objects in the process.
 *
 * Payload: {"__proto__": {"isAdmin": true}}
 * After merge, ({}).isAdmin === true for ALL objects.
 */
function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (
      typeof source[key] === "object" &&
      source[key] !== null &&
      !Array.isArray(source[key])
    ) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]); // recursive, no __proto__ guard
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// ─── Authentication ─────────────────────────────────────────

const SESSIONS = new Map();

/**
 * BUG 2: Timing side-channel in token comparison.
 * Using === for string comparison leaks token length and content
 * via timing differences. An attacker can brute-force the token
 * byte by byte.
 */
function validateSession(token) {
  const session = SESSIONS.get("active");
  if (!session) return false;
  return session.token === token; // timing-unsafe comparison
}

/**
 * BUG 3: Weak randomness for session tokens.
 * Math.random() is not cryptographically secure. The internal
 * PRNG state can be reconstructed from ~600 observed outputs,
 * allowing token prediction.
 */
function createSession(userId) {
  const token = Array.from({ length: 32 }, () =>
    Math.floor(Math.random() * 16).toString(16)
  ).join("");

  SESSIONS.set("active", { userId, token, created: Date.now() });
  return token;
}

// ─── Request Processing ─────────────────────────────────────

/**
 * BUG 4: ReDoS (Regular Expression Denial of Service).
 * The nested quantifiers (.*?)+ cause catastrophic backtracking
 * on crafted input like "key=" + "a".repeat(50).
 * A single request can pin the event loop for minutes.
 */
const PARAM_REGEX = /^([a-zA-Z0-9_]+)=(.*?)+$/;

function parseQueryParam(param) {
  const match = param.match(PARAM_REGEX);
  if (!match) return null;
  return { key: match[1], value: match[2] };
}

/**
 * BUG 5: SSRF via user-controlled URL.
 * The `url` parameter is taken directly from the request and
 * fetched server-side. An attacker can probe internal services:
 *   /proxy?url=http://169.254.169.254/latest/meta-data/
 *   /proxy?url=http://localhost:6379/
 *
 * The domain check is trivially bypassable:
 *   - http://allowed.com@evil.com (userinfo trick)
 *   - http://allowed.com.evil.com (subdomain trick)
 *   - DNS rebinding
 */
function isAllowedDomain(urlStr) {
  try {
    const parsed = new URL(urlStr);
    const allowed = ["api.internal.com", "cdn.example.com"];
    // BUG: includes() checks substring, not exact match
    // "api.internal.com.evil.com" passes this check
    return allowed.some((d) => parsed.hostname.includes(d));
  } catch {
    return false;
  }
}

function proxyRequest(targetUrl) {
  return new Promise((resolve, reject) => {
    if (!isAllowedDomain(targetUrl)) {
      return reject(new Error("Domain not allowed"));
    }

    const parsedUrl = new URL(targetUrl);
    const client = parsedUrl.protocol === "https:" ? https : http;

    // BUG 6: Follows redirects implicitly — an allowed domain can
    // 302 to an internal IP, bypassing the domain check entirely.
    client.get(targetUrl, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve(data));
    });
  });
}

// ─── Template Engine ────────────────────────────────────────

/**
 * BUG 7: Server-Side Template Injection via vm.runInNewContext.
 * The "sandbox" is trivially escapable:
 *   {{this.constructor.constructor('return process')().exit()}}
 *
 * vm module is NOT a security boundary — the Node.js docs
 * explicitly warn against using it for untrusted code.
 */
function renderTemplate(templateStr, data) {
  return templateStr.replace(/\{\{(.+?)\}\}/g, (_, expr) => {
    try {
      const sandbox = { ...data };
      return vm.runInNewContext(expr.trim(), sandbox, { timeout: 100 });
    } catch {
      return "";
    }
  });
}

// ─── Authorization ──────────────────────────────────────────

/**
 * BUG 8: Mass Assignment / Insecure Object Binding.
 * User-supplied JSON is spread directly into the user object.
 * An attacker can set { "role": "admin" } or { "verified": true }.
 */
function updateUserProfile(existingUser, requestBody) {
  const updated = { ...existingUser, ...JSON.parse(requestBody) };
  return updated;
}

/**
 * BUG 9: Broken access control via type coercion.
 * If userId comes from query string as "123" (string) and
 * resourceOwnerId is 123 (number), == returns true BUT the
 * real check should be strict. Worse: "123 " == 123 is also true.
 * And NaN == NaN is false, so NaN userId bypasses all checks.
 */
function canAccessResource(userId, resource) {
  if (userId == resource.ownerId) return true; // loose equality
  if (resource.public) return true;
  return false;
}

// ─── Rate Limiter ───────────────────────────────────────────

const rateLimitStore = {};

/**
 * BUG 10: Race condition in rate limiter.
 * Between reading the count and writing the incremented value,
 * concurrent requests can slip through. Under high concurrency
 * this effectively disables rate limiting.
 *
 * Also: keying by X-Forwarded-For is spoofable — attacker sets
 * a different IP per request to bypass the limit entirely.
 */
function checkRateLimit(req) {
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
  const now = Date.now();
  const window = 60000;

  if (!rateLimitStore[ip] || now - rateLimitStore[ip].start > window) {
    rateLimitStore[ip] = { start: now, count: 1 };
    return true;
  }

  rateLimitStore[ip].count++;
  return rateLimitStore[ip].count <= defaultConfig.rateLimit;
}

// ─── Server ─────────────────────────────────────────────────

const server = http.createServer(async (req, res) => {
  if (!checkRateLimit(req)) {
    res.writeHead(429);
    return res.end("Too Many Requests");
  }

  if (req.url.startsWith("/config") && req.method === "POST") {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const userConfig = JSON.parse(body); // no try-catch, crashes on bad JSON
      deepMerge(defaultConfig, userConfig); // prototype pollution
      res.end("Config updated");
    });
    return;
  }

  if (req.url.startsWith("/proxy")) {
    const params = new URL(req.url, "http://localhost").searchParams;
    try {
      const data = await proxyRequest(params.get("url"));
      res.end(data);
    } catch (e) {
      res.writeHead(403);
      res.end(e.message);
    }
    return;
  }

  res.writeHead(200);
  res.end("OK");
});

server.listen(3000);

module.exports = {
  deepMerge,
  validateSession,
  createSession,
  parseQueryParam,
  isAllowedDomain,
  renderTemplate,
  updateUserProfile,
  canAccessResource,
  checkRateLimit,
};
