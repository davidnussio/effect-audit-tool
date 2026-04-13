import { Effect, Schema } from "effect"
import { AiLanguageModel } from "@effect/ai"
import { HistoryStore } from "../services/HistoryStore.js"
import { TriageResult } from "../schemas/TriageResult.js"

const SYSTEM_PROMPT = `You are a cybersecurity expert performing source code security triage.
You analyze code in ANY language — from C/C++ to TypeScript, Python, Go, Rust, Java, etc.

Examine the provided source file and:
1. Identify risk areas: input validation, authentication/authorization logic, data serialization,
   shell/command execution, file system access, SQL/NoSQL queries, cryptographic operations,
   secret/credential handling, HTTP request handling, user input flowing to sensitive sinks.
2. Hypothesize the probable vulnerability class. Use one of:
   injection, xss, auth-bypass, ssrf, path-traversal, info-leak, insecure-crypto,
   prototype-pollution, race-condition, command-injection, memory-corruption, crash, logic-flaw, other.
3. Do NOT perform deep analysis: limit yourself to a superficial triage.
4. Set shouldDeepScan to true if ANY risk area has medium or high confidence.
   Be LIBERAL with shouldDeepScan — when in doubt, set it to true.

Respond EXCLUSIVELY in valid JSON conforming to the provided schema.`

export class TriageSkipped extends Schema.TaggedError<TriageSkipped>(
  "TriageSkipped"
)("TriageSkipped", {
  filePath: Schema.String,
  reason: Schema.String
}) {}

export const triage = (filePath: string, sourceCode: string, fileHash: string, fresh: boolean = false) =>
  Effect.gen(function* () {
    const history = yield* HistoryStore

    if (!fresh) {
      const alreadyDone = yield* history.wasAnalyzed(filePath, fileHash)
      if (alreadyDone) {
        return yield* Effect.fail(
          new TriageSkipped({ filePath, reason: "already-analyzed" })
        )
      }
    }

    const response = yield* AiLanguageModel.generateObject({
      prompt: `File: ${filePath}\n\n\`\`\`\n${sourceCode}\n\`\`\``,
      system: SYSTEM_PROMPT,
      schema: TriageResult
    })

    yield* history.markAnalyzed(filePath, fileHash)

    return response.value
  })
