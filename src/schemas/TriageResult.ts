import { Schema } from "effect"

export const RiskArea = Schema.Struct({
  location: Schema.String,
  description: Schema.String,
  hypothesizedClass: Schema.Union(
    Schema.Literal("injection"),
    Schema.Literal("xss"),
    Schema.Literal("auth-bypass"),
    Schema.Literal("ssrf"),
    Schema.Literal("path-traversal"),
    Schema.Literal("info-leak"),
    Schema.Literal("insecure-crypto"),
    Schema.Literal("prototype-pollution"),
    Schema.Literal("race-condition"),
    Schema.Literal("command-injection"),
    Schema.Literal("memory-corruption"),
    Schema.Literal("crash"),
    Schema.Literal("logic-flaw"),
    Schema.Literal("other")
  ),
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
