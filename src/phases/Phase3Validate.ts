import { Effect } from "effect"
import { AiLanguageModel } from "@effect/ai"
import { ValidationResult } from "../schemas/ValidationResult.js"
import type { AuditReport } from "../schemas/AuditReport.js"

const SYSTEM_PROMPT = `You are a red-team validator with strict but fair standards.

VALIDATION RULES:
1. Accept a vulnerability if the trigger path is realistic — an attacker with network access
   or ability to provide input could plausibly exploit it.
2. REJECT purely theoretical bugs with no concrete attack scenario.
3. REJECT bugs that require physical access, kernel-level privileges, or exotic configurations.
4. For web/application vulnerabilities (XSS, injection, SSRF, etc.), accept them if the report
   shows a clear flow from user-controlled input to a dangerous sink.
5. For hardcoded secrets or insecure crypto, accept if the report identifies the specific
   secret or weak algorithm.
6. If the report lacks sufficient detail to judge, REJECT.

You do NOT have access to the source code. Evaluate solely based on the report.
Respond EXCLUSIVELY in valid JSON conforming to the provided schema.`

export const validate = (report: AuditReport) =>
  Effect.gen(function* () {
    const reportMd = formatReportAsMarkdown(report)

    const response = yield* AiLanguageModel.generateObject({
      prompt: reportMd,
      system: SYSTEM_PROMPT,
      schema: ValidationResult
    })

    return response.value
  })

export const formatReportAsMarkdown = (report: AuditReport): string => {
  const vulns = report.vulnerabilities
    .map(
      (v, i) => `### ${i + 1}. ${v.title}
- **Severity**: ${v.severity}
- **CWE**: ${v.cweId}
- **Affected lines**: ${v.affectedLines}
- **Description**: ${v.description}
- **Trigger path**: ${v.triggerPath}
- **Proof sketch**: ${v.proofSketch}

#### Exploit PoC
\`\`\`${v.exploitLanguage}
${v.exploitExample}
\`\`\``
    )
    .join("\n\n")

  return `# Security Audit Report: ${report.filePath}

${report.summary}

## Vulnerabilities Found

${vulns || "_No vulnerabilities found._"}`
}
