import { Schema } from "effect"

export const VulnVerdict = Schema.Struct({
  title: Schema.String,
  accepted: Schema.Boolean,
  reasoning: Schema.String,
  triggerPathRealistic: Schema.Boolean,
  cvssAdjustment: Schema.Number,
  falsePositiveProbability: Schema.Union(
    Schema.Literal("low"),
    Schema.Literal("medium"),
    Schema.Literal("high")
  ),
  rejectionReason: Schema.Union(
    Schema.Literal("none"),
    Schema.Literal("theoretical-only"),
    Schema.Literal("insufficient-detail"),
    Schema.Literal("requires-privileged-access"),
    Schema.Literal("mitigated-by-environment"),
    Schema.Literal("incorrect-analysis"),
    Schema.Literal("duplicate")
  )
})

export const ValidationResult = Schema.Struct({
  overallAccepted: Schema.Boolean,
  verdicts: Schema.Array(VulnVerdict),
  notes: Schema.String
})

export type ValidationResult = typeof ValidationResult.Type
