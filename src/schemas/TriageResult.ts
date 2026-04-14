import { Schema } from "effect"

export const VulnerabilityClass = Schema.Union(
  // Injection family
  Schema.Literal("injection"),
  Schema.Literal("xss"),
  Schema.Literal("command-injection"),
  Schema.Literal("deserialization"),
  // Access control
  Schema.Literal("auth-bypass"),
  Schema.Literal("broken-access-control"),
  Schema.Literal("idor"),
  Schema.Literal("mass-assignment"),
  // Network / request
  Schema.Literal("ssrf"),
  Schema.Literal("open-redirect"),
  // File / path
  Schema.Literal("path-traversal"),
  // Information
  Schema.Literal("info-leak"),
  Schema.Literal("hardcoded-secret"),
  // Cryptography
  Schema.Literal("insecure-crypto"),
  // Language-specific
  Schema.Literal("prototype-pollution"),
  Schema.Literal("redos"),
  // Concurrency
  Schema.Literal("race-condition"),
  // Memory safety (native code)
  Schema.Literal("memory-corruption"),
  Schema.Literal("crash"),
  // Supply chain
  Schema.Literal("supply-chain"),
  // General
  Schema.Literal("logic-flaw"),
  Schema.Literal("other")
)

export const OwaspCategory = Schema.Union(
  Schema.Literal("A01:2021-Broken Access Control"),
  Schema.Literal("A02:2021-Cryptographic Failures"),
  Schema.Literal("A03:2021-Injection"),
  Schema.Literal("A04:2021-Insecure Design"),
  Schema.Literal("A05:2021-Security Misconfiguration"),
  Schema.Literal("A06:2021-Vulnerable and Outdated Components"),
  Schema.Literal("A07:2021-Identification and Authentication Failures"),
  Schema.Literal("A08:2021-Software and Data Integrity Failures"),
  Schema.Literal("A09:2021-Security Logging and Monitoring Failures"),
  Schema.Literal("A10:2021-Server-Side Request Forgery"),
  Schema.Literal("N/A")
)

export const RiskArea = Schema.Struct({
  location: Schema.String,
  description: Schema.String,
  hypothesizedClass: VulnerabilityClass,
  owaspCategory: OwaspCategory,
  confidence: Schema.Union(
    Schema.Literal("low"),
    Schema.Literal("medium"),
    Schema.Literal("high")
  )
})

export const TriageResult = Schema.Struct({
  filePath: Schema.String,
  riskAreas: Schema.Array(RiskArea),
  shouldDeepScan: Schema.Boolean,
  reasoning: Schema.String
})

export type TriageResult = typeof TriageResult.Type
