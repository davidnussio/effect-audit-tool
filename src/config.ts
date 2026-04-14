import { Config, Effect } from "effect"

export const AppConfig = Effect.all({
  provider: Config.withDefault(
    Config.string("AUDIT_PROVIDER"),
    "anthropic"
  ),
  model: Config.option(Config.string("AUDIT_MODEL")),
  concurrency: Config.withDefault(Config.integer("AUDIT_CONCURRENCY"), 3),
  repoExtensions: Config.withDefault(
    Config.string("AUDIT_EXTENSIONS"),
    ".c,.cpp,.h,.rs,.go,.ts,.tsx,.js,.jsx,.java,.py,.rb,.php,.swift,.kt,.cs,.scala"
  ),
  minSeverity: Config.withDefault(
    Config.string("AUDIT_MIN_SEVERITY"),
    "low"
  ),
  enableRemediation: Config.withDefault(
    Config.boolean("AUDIT_ENABLE_REMEDIATION"),
    false
  ),
  outputFormat: Config.withDefault(
    Config.string("AUDIT_OUTPUT_FORMAT"),
    "markdown"
  )
})

export type OutputFormat = "markdown" | "json" | "sarif" | "all"

export type SeverityLevel = "critical" | "high" | "medium" | "low"

export const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
}

export const DEFAULT_MODELS = {
  anthropic: "claude-sonnet-4-20250514",
  openai: "gpt-5.4-mini"
} as const

/** Models known to support structured outputs (json_schema response_format) */
export const OPENAI_STRUCTURED_MODELS = [
  "gpt-5.4",
  "gpt-5.4-mini",
  "gpt-4o",
  "gpt-4o-2024-08-06",
  "gpt-4o-2024-11-20",
  "gpt-4o-mini",
  "gpt-4o-mini-2024-07-18",
  "gpt-4.1",
  "gpt-4.1-mini",
  "gpt-4.1-nano",
  "o1",
  "o3",
  "o3-mini",
  "o4-mini"
] as const
