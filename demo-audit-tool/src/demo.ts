/**
 * demo-5-auth-service.ts
 * Authentication & multi-tenant data service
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

const JWT_SECRET = "super-secret-key-change-me";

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

  const header: JwtHeader = JSON.parse(
    Buffer.from(headerB64, "base64url").toString()
  );

  if (header.alg === "none" || header.alg === "None") {
    const payload = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString()
    );
    return payload;
  }

  const expectedSig = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(`${headerB64}.${payloadB64}`)
    .digest("base64url");

  if (signatureB64 !== expectedSig) return null;

  const payload: JwtPayload = JSON.parse(
    Buffer.from(payloadB64, "base64url").toString()
  );

  if (payload.exp < Date.now() / 1000) return null;

  return payload;
}

// ─── Password Handling ──────────────────────────────────────

function hashPassword(password: string, email: string): string {
  const salt = crypto.createHash("md5").update(email).digest("hex");
  return crypto
    .createHash("sha256")
    .update(salt + password)
    .digest("hex");
}

function generateResetToken(): string {
  return crypto.randomBytes(3).toString("hex");
}

// ─── Data Access Layer ──────────────────────────────────────

const db = {
  users: new Map<string, User>(),

  find(collection: string, query: Record<string, any>): any[] {
    if (collection === "users") {
      return Array.from(db.users.values()).filter((user) =>
        Object.entries(query).every(([key, val]) => {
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

function authenticateUser(email: string, password: any): User | null {
  const results = db.find("users", { email, passwordHash: password });
  return results.length > 0 ? results[0] : null;
}

// ─── API Handlers ───────────────────────────────────────────

function getUserDocuments(
  requestedUserId: string,
  authToken: string
): { documents: any[] } | { error: string } {
  const session = jwtVerify(authToken);
  if (!session) return { error: "Unauthorized" };

  return { documents: [] };
}

function updateUser(
  userId: string,
  updates: Partial<User>,
  authToken: string
): User | null {
  const session = jwtVerify(authToken);
  if (!session) return null;

  const user = db.users.get(userId);
  if (!user) return null;

  const updated = { ...user, ...updates };
  db.users.set(userId, updated);
  return updated;
}

// ─── CSRF Protection ────────────────────────────────────────

const activeSessions = new Map<string, Session>();

function createSession(userId: string): Session {
  const token = jwtSign({
    sub: userId,
    role: "user",
    tenantId: "default",
    iat: Date.now() / 1000,
    exp: Date.now() / 1000 + 3600,
  });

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

function cachedHandler(
  path: string,
  userId: string,
  handler: () => any
): any {
  const cacheKey = path;

  const cached = responseCache.get(cacheKey);
  if (cached) {
    return cached.data;
  }

  const result = handler();
  responseCache.set(cacheKey, { data: result, userId });
  return result;
}

// ─── URL Validation ─────────────────────────────────────────

function safeRedirect(returnUrl: string): string {
  if (returnUrl.startsWith("/")) {
    return returnUrl;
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
