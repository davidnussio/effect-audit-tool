import { Schema } from "effect"

export const VulnVerdict = Schema.Struct({
  title: Schema.String,
  accepted: Schema.Boolean,
  reasoning: Schema.String,
  triggerPathRealistic: Schema.Boolean
})

export const ValidationResult = Schema.Struct({
  overallAccepted: Schema.Boolean,
  verdicts: Schema.Array(VulnVerdict),
  notes: Schema.String
})

export type ValidationResult = typeof ValidationResult.Type
