import { Context, Effect } from "effect"

export class HistoryStore extends Context.Tag("HistoryStore")<
  HistoryStore,
  {
    readonly wasAnalyzed: (filePath: string, hash: string) => Effect.Effect<boolean>
    readonly markAnalyzed: (filePath: string, hash: string) => Effect.Effect<void>
  }
>() {}
