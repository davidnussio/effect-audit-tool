import { Schema } from "effect"

export const Severity = Schema.Union(
  Schema.Literal("critical"),
  Schema.Literal("high"),
  Schema.Literal("medium"),
  Schema.Literal("low")
)

export const Confidence = Schema.Union(
  Schema.Literal("confirmed"),
  Schema.Literal("likely"),
  Schema.Literal("possible")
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

export const Vulnerability = Schema.Struct({
  title: Schema.String,
  cweId: Schema.String,
  severity: Severity,
  cvssScore: Schema.Number,
  cvssVector: Schema.String,
  confidence: Confidence,
  owaspCategory: OwaspCategory,
  description: Schema.String,
  triggerPath: Schema.String,
  affectedLines: Schema.String,
  proofSketch: Schema.String,
  exploitExample: Schema.String,
  exploitLanguage: Schema.String,
  remediationAdvice: Schema.String,
  references: Schema.Array(Schema.String)
})

export const AuditReport = Schema.Struct({
  filePath: Schema.String,
  vulnerabilities: Schema.Array(Vulnerability),
  summary: Schema.String
})

export type AuditReport = typeof AuditReport.Type
export type Vulnerability = typeof Vulnerability.Type
export type Severity = typeof Severity.Type
