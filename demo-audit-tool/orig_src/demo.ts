/**
 * demo-5-auth-service.ts
 * Authentication & multi-tenant data service — contains subtle
 * JWT bypass, NoSQL injection, IDOR, cache poisoning, and
 * cryptographic misuse vulnerabilities.
 *
 * Runtime: Bun / Node.js with typical dependencies.
 */

import crypto from "node:crypto";

// ─── Types ──────────────────────────────────────────────────

interface User {
  id: string;
  email: string;
  role: "user" | "admin" | "superadmin";
  tenantId: string;
  passwordHash: string;
  mfaSecret?: string;
}

interface JwtHeader {
  alg: string;
  typ: string;
}

interface JwtPayload {
  sub: string;
  role: string;
  tenantId: string;
  iat: number;
  exp: number;
}

interface Session {
  userId: string;
  token: string;
  csrfToken: string;
  createdAt: number;
}

// ─── JWT Implementation ─────────────────────────────────────

const JWT_SECRET = "super-secret-key-change-me"; // BUG 1: hardcoded secret

/**
 * BUG 2: Algorithm confusion / "none" algorithm bypass.
 * The verify function reads the algorithm from the TOKEN HEADER
 * (attacker-controlled) instead of enforcing a fixed algorithm.
 *
 * Attack 1: Set alg to "none" and remove the signature.
 *   Header: {"alg":"none","typ":"JWT"}
 *   The verify function skips signature check entirely.
 *
 * Attack 2: Set alg to "HS256" with the RSA public key as secret
 *   (if the system uses RS256 normally). Classic alg confusion.
 *
 * This is CVE-2015-9235 and still appears in custom JWT implementations.
 */
function jwtSign(payload: JwtPayload): string {
  const header: JwtHeader = { alg: "HS256", typ: "JWT" };

  const headerB64 = Buffer.from(JSON.stringify(header)).toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");

  const signature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(`${headerB64}.${payloadB64}`)
    .digest("base64url");

  return `${headerB64}.${payloadB64}.${signature}`;
}

function jwtVerify(token: string): JwtPayload | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [headerB64, payloadB64, signatureB64] = parts;

  // BUG: reads alg from the token itself (attacker-controlled)
  const header: JwtHeader = JSON.parse(
    Buffer.from(headerB64, "base64url").toString()
  );

  // BUG 2a: "none" algorithm bypass
  if (header.alg === "none" || header.alg === "None") {
    // Skips signature verification entirely!
    const payload = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString()
    );
    return payload;
  }

  const expectedSig = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(`${headerB64}.${payloadB64}`)
    .digest("base64url");

  // BUG 3: Non-constant-time comparison — timing side channel
  if (signatureB64 !== expectedSig) return null;

  const payload: JwtPayload = JSON.parse(
    Buffer.from(payloadB64, "base64url").toString()
  );

  /**
   * BUG 4: Expiration check uses client-provided "iat" as reference.
   * If an attacker sets iat to a future date, the token never expires.
   * Should use server-side current time only.
   */
  if (payload.exp < Date.now() / 1000) return null;

  return payload;
}

// ─── Password Handling ──────────────────────────────────────

/**
 * BUG 5: Fast hash for password storage.
 * SHA-256 is designed to be FAST — an attacker can test billions
 * of candidates per second with a GPU.
 * Should use bcrypt/scrypt/argon2 with a high work factor.
 *
 * BUG 6: Salt is derived from the email (deterministic).
 * If two users have the same password on different systems,
 * their hashes are identical if the email is the same.
 * Salt should be random and unique per user.
 */
function hashPassword(password: string, email: string): string {
  const salt = crypto.createHash("md5").update(email).digest("hex");
  return crypto
    .createHash("sha256")
    .update(salt + password)
    .digest("hex");
}

/**
 * BUG 7: Password reset token with insufficient entropy.
 * 6 hex chars = 24 bits = 16 million possibilities.
 * At 1000 req/s, brute-force in ~4.6 hours.
 * No rate limiting on the reset endpoint.
 */
function generateResetToken(): string {
  return crypto.randomBytes(3).toString("hex"); // only 24 bits!
}

// ─── Data Access Layer ──────────────────────────────────────

// Simulated MongoDB-like query interface
const db = {
  users: new Map<string, User>(),

  find(collection: string, query: Record<string, any>): any[] {
    // Simplified query engine for demo purposes
    if (collection === "users") {
      return Array.from(db.users.values()).filter((user) =>
        Object.entries(query).every(([key, val]) => {
          // BUG 8: supports $gt, $ne, $regex operators from user input
          // This enables NoSQL injection attacks
          if (typeof val === "object" && val !== null) {
            if ("$ne" in val) return (user as any)[key] !== val.$ne;
            if ("$gt" in val) return (user as any)[key] > val.$gt;
            if ("$regex" in val) return new RegExp(val.$regex).test((user as any)[key]);
          }
          return (user as any)[key] === val;
        })
      );
    }
    return [];
  },
};

/**
 * BUG 9: NoSQL Injection via query parameter.
 * If the API receives:
 *   POST /login { "email": "admin@x.com", "password": {"$ne": ""} }
 *
 * The password check becomes: password !== "" which is always true.
 * The attacker logs in as any user without knowing the password.
 *
 * This works because the raw request body is passed as a query
 * without type-checking the password field.
 */
function authenticateUser(email: string, password: any): User | null {
  const results = db.find("users", { email, passwordHash: password });
  return results.length > 0 ? results[0] : null;
}

// ─── API Handlers ───────────────────────────────────────────

/**
 * BUG 10: IDOR (Insecure Direct Object Reference).
 * The userId comes from the URL path parameter, not from the
 * authenticated session. An attacker changes the ID to access
 * another user's data:
 *   GET /api/users/other-user-id/documents
 *
 * The JWT is only checked for validity, not matched against
 * the requested resource.
 */
function getUserDocuments(
  requestedUserId: string,
  authToken: string
): { documents: any[] } | { error: string } {
  const session = jwtVerify(authToken);
  if (!session) return { error: "Unauthorized" };

  // BUG: no check that session.sub === requestedUserId
  // Any authenticated user can access any other user's documents

  // Also BUG 11: no tenant isolation
  // User from tenant A can access tenant B's data by guessing user IDs
  return { documents: [] }; // would return requestedUserId's docs
}

/**
 * BUG 12: Mass assignment in role update.
 * The entire request body is spread into the user object.
 * An attacker can send { "role": "superadmin", "tenantId": "victim-tenant" }
 * to escalate privileges AND cross tenant boundaries.
 */
function updateUser(
  userId: string,
  updates: Partial<User>,
  authToken: string
): User | null {
  const session = jwtVerify(authToken);
  if (!session) return null;

  const user = db.users.get(userId);
  if (!user) return null;

  // BUG: no field allowlist — spreads all properties
  const updated = { ...user, ...updates };
  db.users.set(userId, updated);
  return updated;
}

// ─── CSRF Protection ────────────────────────────────────────

const activeSessions = new Map<string, Session>();

/**
 * BUG 13: CSRF token generated from predictable seed.
 * Using the userId + timestamp means an attacker who knows
 * the user ID and approximate login time can predict the token.
 * CSRF tokens must be cryptographically random.
 */
function createSession(userId: string): Session {
  const token = jwtSign({
    sub: userId,
    role: "user",
    tenantId: "default",
    iat: Date.now() / 1000,
    exp: Date.now() / 1000 + 3600,
  });

  // BUG: predictable CSRF token
  const csrfToken = crypto
    .createHash("sha256")
    .update(userId + Date.now().toString())
    .digest("hex")
    .slice(0, 16);

  const session: Session = {
    userId,
    token,
    csrfToken,
    createdAt: Date.now(),
  };

  activeSessions.set(token, session);
  return session;
}

// ─── Response Cache ─────────────────────────────────────────

const responseCache = new Map<string, { data: any; userId: string }>();

/**
 * BUG 14: Cache poisoning / authorization bypass via cache key.
 * The cache key is the URL path only — doesn't include the user ID
 * or tenant ID. User A requests /api/reports/financial, it gets cached.
 * User B (different tenant, lower privilege) requests the same path
 * and receives User A's confidential data from cache.
 *
 * This is a real-world pattern: Cloudflare, CDN, or app-level cache
 * that doesn't vary on authorization headers.
 */
function cachedHandler(
  path: string,
  userId: string,
  handler: () => any
): any {
  // BUG: cache key doesn't include userId or tenantId
  const cacheKey = path;

  const cached = responseCache.get(cacheKey);
  if (cached) {
    // Serves cached response regardless of who's requesting
    return cached.data;
  }

  const result = handler();
  responseCache.set(cacheKey, { data: result, userId });
  return result;
}

// ─── URL Validation ─────────────────────────────────────────

/**
 * BUG 15: Open redirect via insufficient URL validation.
 * The check only verifies the URL starts with "/" but doesn't
 * catch protocol-relative URLs like "//evil.com" which browsers
 * interpret as "https://evil.com".
 *
 * Also misses "\/evil.com" and "/\evil.com" which some browsers
 * normalize to "//evil.com".
 */
function safeRedirect(returnUrl: string): string {
  if (returnUrl.startsWith("/")) {
    return returnUrl; // "//evil.com" passes this check
  }
  return "/";
}

// ─── Export ─────────────────────────────────────────────────

export {
  jwtSign,
  jwtVerify,
  hashPassword,
  generateResetToken,
  authenticateUser,
  getUserDocuments,
  updateUser,
  createSession,
  cachedHandler,
  safeRedirect,
};
