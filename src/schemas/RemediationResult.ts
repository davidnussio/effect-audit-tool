import { Schema } from "effect"

export const RemediationEntry = Schema.Struct({
  vulnTitle: Schema.String,
  fixDiff: Schema.String,
  explanation: Schema.String,
  bestPractices: Schema.Array(Schema.String),
  alternativeApproaches: Schema.Array(
    Schema.Struct({
      approach: Schema.String,
      securityLevel: Schema.Union(
        Schema.Literal("strong"),
        Schema.Literal("moderate"),
        Schema.Literal("minimal")
      ),
      tradeoffs: Schema.String
    })
  )
})

export const RemediationResult = Schema.Struct({
  filePath: Schema.String,
  remediations: Schema.Array(RemediationEntry),
  overallSecurityPosture: Schema.String
})

export type RemediationResult = typeof RemediationResult.Type
