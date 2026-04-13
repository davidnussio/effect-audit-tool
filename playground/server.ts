/**
 * Vulnerable demo server — wraps demo-audit-tool/src/demo.ts functions
 * as HTTP endpoints for exploit testing.
 *
 * Run: bun run playground/server.ts
 */

import crypto from "node:crypto"

// ─── Types ──────────────────────────────────────────────────

interface User {
  id: string
  email: string
  role: "user" | "admin" | "superadmin"
  tenantId: string
  passwordHash: string
  mfaSecret?: string
}

interface JwtHeader { alg: string; typ: string }
interface JwtPayload { sub: string; role: string; tenantId: string; iat: number; exp: number }
interface Session { userId: string; token: string; csrfToken: string; createdAt: number }

// ─── JWT (vulnerable) ───────────────────────────────────────

const JWT_SECRET = "super-secret-key-change-me"

function jwtSign(payload: JwtPayload): string {
  const header: JwtHeader = { alg: "HS256", typ: "JWT" }
  const headerB64 = Buffer.from(JSON.stringify(header)).toString("base64url")
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url")
  const signature = crypto.createHmac("sha256", JWT_SECRET)
    .update(`${headerB64}.${payloadB64}`).digest("base64url")
  return `${headerB64}.${payloadB64}.${signature}`
}

function jwtVerify(token: string): JwtPayload | null {
  const parts = token.split(".")
  if (parts.length !== 3) return null
  const [headerB64, payloadB64, signatureB64] = parts

  // ⚠️ VULN: accepts alg=none — skips signature verification
  const header: JwtHeader = JSON.parse(Buffer.from(headerB64!, "base64url").toString())
  if (header.alg === "none" || header.alg === "None") {
    return JSON.parse(Buffer.from(payloadB64!, "base64url").toString())
  }

  const expectedSig = crypto.createHmac("sha256", JWT_SECRET)
    .update(`${headerB64}.${payloadB64}`).digest("base64url")
  if (signatureB64 !== expectedSig) return null

  const payload: JwtPayload = JSON.parse(Buffer.from(payloadB64!, "base64url").toString())
  if (payload.exp < Date.now() / 1000) return null
  return payload
}

// ─── Password (vulnerable) ──────────────────────────────────

function hashPassword(password: string, email: string): string {
  // ⚠️ VULN: MD5 salt + single SHA-256 — not a real KDF
  const salt = crypto.createHash("md5").update(email).digest("hex")
  return crypto.createHash("sha256").update(salt + password).digest("hex")
}

function generateResetToken(): string {
  // ⚠️ VULN: only 3 bytes = 16M possibilities — brute-forceable
  return crypto.randomBytes(3).toString("hex")
}

// ─── Data Access (vulnerable) ───────────────────────────────

const users = new Map<string, User>()

function dbFind(query: Record<string, any>): User[] {
  // ⚠️ VULN: interprets object values as operators ($ne, $gt, $regex)
  return Array.from(users.values()).filter((user) =>
    Object.entries(query).every(([key, val]) => {
      if (typeof val === "object" && val !== null) {
        if ("$ne" in val) return (user as any)[key] !== val.$ne
        if ("$gt" in val) return (user as any)[key] > val.$gt
        if ("$regex" in val) return new RegExp(val.$regex).test((user as any)[key])
      }
      return (user as any)[key] === val
    })
  )
}

// ─── Response Cache (vulnerable) ────────────────────────────

const responseCache = new Map<string, { data: any; userId: string }>()

// ─── Seed demo data ─────────────────────────────────────────

const seedUsers = () => {
  const alice: User = {
    id: "alice-001",
    email: "alice@corp.com",
    role: "admin",
    tenantId: "tenant-a",
    passwordHash: hashPassword("alice-secret-123", "alice@corp.com"),
  }
  const bob: User = {
    id: "bob-002",
    email: "bob@corp.com",
    role: "user",
    tenantId: "tenant-b",
    passwordHash: hashPassword("bob-password", "bob@corp.com"),
  }
  users.set(alice.id, alice)
  users.set(bob.id, bob)
  console.log("🌱 Seeded users: alice (admin, tenant-a), bob (user, tenant-b)")
}

// ─── HTTP Server ────────────────────────────────────────────

const server = Bun.serve({
  port: 4000,
  async fetch(req) {
    const url = new URL(req.url)
    const json = async () => req.json().catch(() => ({}))

    try {
      // POST /login { email, password }
      if (url.pathname === "/login" && req.method === "POST") {
        const { email, password } = await json() as any
        const hash = hashPassword(password, email)
        const found = dbFind({ email, passwordHash: hash })
        if (found.length === 0) return Response.json({ error: "Invalid credentials" }, { status: 401 })
        const user = found[0]!
        const token = jwtSign({
          sub: user.id, role: user.role, tenantId: user.tenantId,
          iat: Date.now() / 1000, exp: Date.now() / 1000 + 3600,
        })
        return Response.json({ token, user: { id: user.id, email: user.email, role: user.role } })
      }

      // GET /me  (Authorization: Bearer <token>)
      if (url.pathname === "/me") {
        const session = jwtVerify(req.headers.get("authorization")?.replace("Bearer ", "") ?? "")
        if (!session) return Response.json({ error: "Unauthorized" }, { status: 401 })
        const user = users.get(session.sub)
        return Response.json({ session, user: user ?? null })
      }

      // POST /users/:id/update { updates }  (Authorization: Bearer <token>)
      if (url.pathname.startsWith("/users/") && url.pathname.endsWith("/update") && req.method === "POST") {
        const userId = url.pathname.split("/")[2]!
        const token = req.headers.get("authorization")?.replace("Bearer ", "") ?? ""
        const session = jwtVerify(token)
        if (!session) return Response.json({ error: "Unauthorized" }, { status: 401 })
        // ⚠️ VULN: no authz check — any authenticated user can update any other user
        const user = users.get(userId)
        if (!user) return Response.json({ error: "Not found" }, { status: 404 })
        const { updates } = await json() as any
        const updated = { ...user, ...updates }
        users.set(userId, updated)
        return Response.json({ updated })
      }

      // POST /reset-token
      if (url.pathname === "/reset-token" && req.method === "POST") {
        const token = generateResetToken()
        return Response.json({ resetToken: token, entropy: "24 bits (3 bytes)" })
      }

      // POST /query { query }  — exposes the vulnerable dbFind
      if (url.pathname === "/query" && req.method === "POST") {
        const { query: q } = await json() as any
        const results = dbFind(q ?? {})
        return Response.json({ results: results.map(u => ({ id: u.id, email: u.email, role: u.role, tenantId: u.tenantId })) })
      }

      // GET /cached/:path  — demonstrates cache poisoning
      if (url.pathname.startsWith("/cached/")) {
        const path = url.pathname
        const token = req.headers.get("authorization")?.replace("Bearer ", "") ?? ""
        const session = jwtVerify(token)
        const userId = session?.sub ?? "anonymous"
        const cached = responseCache.get(path)
        if (cached) return Response.json({ fromCache: true, data: cached.data, cachedForUser: cached.userId })
        const data = { secret: `data-for-${userId}`, timestamp: Date.now() }
        responseCache.set(path, { data, userId })
        return Response.json({ fromCache: false, data, cachedForUser: userId })
      }

      return Response.json({ error: "Not found" }, { status: 404 })
    } catch (e: any) {
      return Response.json({ error: e.message }, { status: 500 })
    }
  },
})

seedUsers()
console.log(`\n🚀 Vulnerable server running on http://localhost:${server.port}`)
console.log(`\nEndpoints:
  POST /login          { email, password }
  GET  /me             Authorization: Bearer <token>
  POST /users/:id/update  { updates }  + Bearer token
  POST /reset-token
  POST /query          { query }  (NoSQL-style)
  GET  /cached/:path   + Bearer token
`)
