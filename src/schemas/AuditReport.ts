import { Schema } from "effect"

export const Vulnerability = Schema.Struct({
  title: Schema.String,
  cweId: Schema.String,
  severity: Schema.Union(
    Schema.Literal("critical"),
    Schema.Literal("high"),
    Schema.Literal("medium"),
    Schema.Literal("low")
  ),
  description: Schema.String,
  triggerPath: Schema.String,
  affectedLines: Schema.String,
  proofSketch: Schema.String,
  exploitExample: Schema.String,
  exploitLanguage: Schema.String
})

export const AuditReport = Schema.Struct({
  filePath: Schema.String,
  vulnerabilities: Schema.Array(Vulnerability),
  summary: Schema.String
})

export type AuditReport = typeof AuditReport.Type
