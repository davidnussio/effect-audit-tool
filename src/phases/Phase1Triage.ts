import { Effect, Schema } from "effect"
import { AiLanguageModel } from "@effect/ai"
import { HistoryStore } from "../services/HistoryStore.js"
import { TriageResult } from "../schemas/TriageResult.js"

const SYSTEM_PROMPT = `You are a cybersecurity expert performing source code security triage.
You analyze code in ANY language — from C/C++ to TypeScript, Python, Go, Rust, Java, PHP, Ruby, Swift, Kotlin, etc.

Examine the provided source file and:
1. Identify risk areas: input validation, authentication/authorization logic, data serialization,
   shell/command execution, file system access, SQL/NoSQL queries, cryptographic operations,
   secret/credential handling, HTTP request handling, user input flowing to sensitive sinks,
   dependency imports, deserialization of untrusted data, URL/redirect handling, regex patterns,
   mass assignment, IDOR patterns, supply chain risks.

2. Hypothesize the probable vulnerability class. Use one of:
   injection, xss, command-injection, deserialization, auth-bypass, broken-access-control, idor,
   mass-assignment, ssrf, open-redirect, path-traversal, info-leak, hardcoded-secret,
   insecure-crypto, prototype-pollution, redos, race-condition, memory-corruption, crash,
   supply-chain, logic-flaw, other.

3. Map each risk to an OWASP Top 10 2021 category:
   - A01:2021-Broken Access Control (auth-bypass, idor, broken-access-control, path-traversal)
   - A02:2021-Cryptographic Failures (insecure-crypto, hardcoded-secret)
   - A03:2021-Injection (injection, xss, command-injection)
   - A04:2021-Insecure Design (logic-flaw, mass-assignment)
   - A05:2021-Security Misconfiguration (info-leak with config exposure)
   - A06:2021-Vulnerable and Outdated Components (supply-chain)
   - A07:2021-Identification and Authentication Failures (auth-bypass with credential issues)
   - A08:2021-Software and Data Integrity Failures (deserialization, supply-chain)
   - A09:2021-Security Logging and Monitoring Failures (info-leak with logging issues)
   - A10:2021-Server-Side Request Forgery (ssrf)
   - Use "N/A" only if no OWASP category applies.

4. Do NOT perform deep analysis: limit yourself to a superficial triage.
5. Set shouldDeepScan to true if ANY risk area has medium or high confidence.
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
