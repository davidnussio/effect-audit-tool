import { Effect } from "effect"
import { AiLanguageModel } from "@effect/ai"
import { AuditReport } from "../schemas/AuditReport.js"
import type { TriageResult } from "../schemas/TriageResult.js"

const SYSTEM_PROMPT = `You are a security auditor specialized in vulnerability research.
You audit code in ANY language — native (C/C++/Rust) and managed (TypeScript, Python, Go, Java, etc.).

INSTRUCTIONS:
- For native code: search for buffer overflow, use-after-free, integer overflow, format string,
  null dereference, double-free.
- For managed/web code: search for SQL injection, NoSQL injection, XSS (stored/reflected/DOM),
  command injection, SSRF, path traversal, insecure deserialization, prototype pollution,
  authentication/authorization bypass, hardcoded secrets/credentials, insecure cryptography,
  race conditions, ReDoS, open redirects, IDOR.
- Consider bugs reachable via network requests, user input, file uploads, environment variables,
  or any external data source.
- IGNORE purely theoretical issues with no concrete attack path.
- For each bug found, describe the complete trigger path from attacker input to impact.
- For cweId, use the CWE identifier if known (e.g. "CWE-79"), otherwise use "N/A".
- If you find NO concrete bugs, return an empty vulnerabilities array.
- For each vulnerability, provide an "exploitExample" field containing a complete, runnable
  proof-of-concept code snippet that demonstrates the exploit. The PoC should:
  * Be self-contained and ready to run (include imports, setup, HTTP requests, etc.)
  * Show the exact malicious input or payload an attacker would use
  * Include comments explaining each step of the attack
  * Use the same language as the audited file when possible, or use curl/Python/shell if more appropriate
- Set "exploitLanguage" to the language of the PoC code (e.g. "typescript", "python", "bash", "c", "java").

Respond EXCLUSIVELY in valid JSON conforming to the provided schema.`

export const audit = (
  filePath: string,
  sourceCode: string,
  triageResult: TriageResult
) =>
  Effect.gen(function* () {
    const context = `## Previous Triage
${JSON.stringify(triageResult, null, 2)}

## Source code: ${filePath}
\`\`\`
${sourceCode}
\`\`\``

    const response = yield* AiLanguageModel.generateObject({
      prompt: context,
      system: SYSTEM_PROMPT,
      schema: AuditReport
    })

    return response.value
  })
