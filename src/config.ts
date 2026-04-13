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
    ".c,.cpp,.h,.rs,.go,.ts,.java"
  )
})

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
