import { Command, Options } from "@effect/cli"
import { BunContext, BunRuntime } from "@effect/platform-bun"
import { FetchHttpClient } from "@effect/platform"
import { Config, Effect, Layer, Option } from "effect"
import { AnthropicClient, AnthropicLanguageModel } from "@effect/ai-anthropic"
import { OpenAiClient, OpenAiLanguageModel } from "@effect/ai-openai"
import type { AiPlan } from "@effect/ai"
import { runPipeline } from "./Orchestrator.js"
import { HistoryStoreLive } from "./services/HistoryStore.live.js"
import { FileScannerLive } from "./services/FileScanner.live.js"
import { ReportStoreLive } from "./services/ReportStore.live.js"
import { AppConfig, DEFAULT_MODELS, OPENAI_STRUCTURED_MODELS } from "./config.js"
import type { OutputFormat, SeverityLevel } from "./config.js"

// ── CLI Options ──
const repoPath = Options.text("repo").pipe(
  Options.withDescription("Path to the source code repository")
)

const provider = Options.choice("provider", ["anthropic", "openai"]).pipe(
  Options.withAlias("p"),
  Options.withDescription("AI provider to use"),
  Options.optional
)

const model = Options.text("model").pipe(
  Options.withAlias("m"),
  Options.withDescription("Model name override (e.g. gpt-4o, claude-sonnet-4-20250514)"),
  Options.optional
)

const fresh = Options.boolean("fresh").pipe(
  Options.withAlias("f"),
  Options.withDescription("Ignore analysis history and re-scan all files"),
  Options.withDefault(false)
)

const minSeverity = Options.choice("min-severity", [
  "critical",
  "high",
  "medium",
  "low"
]).pipe(
  Options.withDescription("Minimum severity level to report (default: low)"),
  Options.optional
)

const outputFormat = Options.choice("format", [
  "markdown",
  "json",
  "sarif",
  "all"
]).pipe(
  Options.withDescription("Output format: markdown, json, sarif, or all (default: markdown)"),
  Options.optional
)

const withRemediation = Options.boolean("with-remediation").pipe(
  Options.withAlias("r"),
  Options.withDescription("Enable Phase 4: AI-generated remediation suggestions"),
  Options.withDefault(false)
)

// ── Provider builders ──
const buildAnthropicProvider = (modelName: string) =>
  Effect.gen(function* () {
    const apiKey = yield* Config.redacted("ANTHROPIC_API_KEY")
    const clientLayer = AnthropicClient.layer({ apiKey }).pipe(
      Layer.provide(FetchHttpClient.layer)
    )
    const aiModel = AnthropicLanguageModel.model(modelName)
    return yield* Effect.provide(aiModel, clientLayer)
  })

const buildOpenAiProvider = (modelName: string) =>
  Effect.gen(function* () {
    const apiKey = yield* Config.redacted("OPENAI_API_KEY")
    const clientLayer = OpenAiClient.layer({ apiKey }).pipe(
      Layer.provide(FetchHttpClient.layer)
    )
    const aiModel = OpenAiLanguageModel.model(modelName)
    return yield* Effect.provide(aiModel, clientLayer)
  })

// ── Audit subcommand ──
const auditCommand = Command.make(
  "audit",
  { repoPath, provider, model, fresh, minSeverity, outputFormat, withRemediation },
  ({ repoPath, provider: providerOpt, model: modelOpt, fresh, minSeverity: minSevOpt, outputFormat: formatOpt, withRemediation }) =>
    Effect.gen(function* () {
      const config = yield* AppConfig

      // CLI flags override env vars
      const chosenProvider = Option.getOrElse(providerOpt, () => config.provider) as
        | "anthropic"
        | "openai"

      const chosenModel = Option.getOrElse(
        modelOpt,
        () =>
          Option.getOrElse(config.model, () => DEFAULT_MODELS[chosenProvider])
      )

      const chosenMinSeverity = Option.getOrElse(
        minSevOpt,
        () => config.minSeverity
      ) as SeverityLevel

      const chosenFormat = Option.getOrElse(
        formatOpt,
        () => config.outputFormat
      ) as OutputFormat

      const chosenRemediation = withRemediation || config.enableRemediation

      const extensions = config.repoExtensions.split(",").map((e) => e.trim())

      yield* Effect.log(`Provider: ${chosenProvider} | Model: ${chosenModel}`)
      yield* Effect.log(`Min severity: ${chosenMinSeverity} | Format: ${chosenFormat} | Remediation: ${chosenRemediation}`)
      yield* Effect.log(`Extensions: ${extensions.join(", ")}`)

      if (chosenProvider === "openai") {
        const supported = OPENAI_STRUCTURED_MODELS as readonly string[]
        if (!supported.some((m) => chosenModel.startsWith(m))) {
          yield* Effect.logWarning(
            `Model "${chosenModel}" may not support Structured Outputs (json_schema). ` +
            `Use gpt-4o, gpt-4o-mini, gpt-4.1, o3, o4-mini or similar. See: https://platform.openai.com/docs/guides/structured-outputs`
          )
        }
      }

      const ai: AiPlan.Provider<any> =
        chosenProvider === "openai"
          ? yield* buildOpenAiProvider(chosenModel)
          : yield* buildAnthropicProvider(chosenModel)

      yield* ai.use(
        runPipeline({
          repoPath,
          concurrency: config.concurrency,
          fresh,
          minSeverity: chosenMinSeverity,
          enableRemediation: chosenRemediation,
          outputFormat: chosenFormat,
          provider: chosenProvider,
          model: chosenModel,
          extensions
        })
      )
    })
)

// ── Root command ──
const rootCommand = Command.make("security-audit").pipe(
  Command.withSubcommands([auditCommand])
)

// ── Services layer (no API key needed) ──
const ServicesLive = Layer.mergeAll(
  HistoryStoreLive,
  FileScannerLive,
  ReportStoreLive
).pipe(Layer.provide(BunContext.layer))

// ── Run ──
const cli = Command.run(rootCommand, {
  name: "security-audit",
  version: "2.0.0"
})

cli(process.argv).pipe(
  Effect.provide(ServicesLive),
  Effect.provide(BunContext.layer),
  BunRuntime.runMain
)
