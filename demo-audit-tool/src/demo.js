/**
 * demo-2-api-gateway.js
 * API Gateway middleware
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

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (
      typeof source[key] === "object" &&
      source[key] !== null &&
      !Array.isArray(source[key])
    ) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// ─── Authentication ─────────────────────────────────────────

const SESSIONS = new Map();

function validateSession(token) {
  const session = SESSIONS.get("active");
  if (!session) return false;
  return session.token === token;
}

function createSession(userId) {
  const token = Array.from({ length: 32 }, () =>
    Math.floor(Math.random() * 16).toString(16)
  ).join("");

  SESSIONS.set("active", { userId, token, created: Date.now() });
  return token;
}

// ─── Request Processing ─────────────────────────────────────

const PARAM_REGEX = /^([a-zA-Z0-9_]+)=(.*?)+$/;

function parseQueryParam(param) {
  const match = param.match(PARAM_REGEX);
  if (!match) return null;
  return { key: match[1], value: match[2] };
}

function isAllowedDomain(urlStr) {
  try {
    const parsed = new URL(urlStr);
    const allowed = ["api.internal.com", "cdn.example.com"];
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

    client.get(targetUrl, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve(data));
    });
  });
}

// ─── Template Engine ────────────────────────────────────────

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

function updateUserProfile(existingUser, requestBody) {
  const updated = { ...existingUser, ...JSON.parse(requestBody) };
  return updated;
}

function canAccessResource(userId, resource) {
  if (userId == resource.ownerId) return true;
  if (resource.public) return true;
  return false;
}

// ─── Rate Limiter ───────────────────────────────────────────

const rateLimitStore = {};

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
      const userConfig = JSON.parse(body);
      deepMerge(defaultConfig, userConfig);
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
