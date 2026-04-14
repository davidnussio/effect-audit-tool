import { Context, Effect } from "effect"
import type { PlatformError } from "@effect/platform/Error"

export class ReportStore extends Context.Tag("ReportStore")<
  ReportStore,
  {
    readonly writePending: (name: string, content: string) => Effect.Effect<void, PlatformError>
    readonly moveToValidated: (name: string) => Effect.Effect<void, PlatformError>
    readonly removePending: (name: string) => Effect.Effect<void, PlatformError>
    readonly writeJson: (name: string, data: unknown) => Effect.Effect<void, PlatformError>
    readonly writeSarif: (data: unknown) => Effect.Effect<void, PlatformError>
    readonly writeSummary: (content: string) => Effect.Effect<void, PlatformError>
    readonly writeRemediation: (name: string, content: string) => Effect.Effect<void, PlatformError>
  }
>() {}
