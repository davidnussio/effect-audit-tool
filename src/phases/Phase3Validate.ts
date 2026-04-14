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

CVSS ADJUSTMENT:
- For each vulnerability, provide a "cvssAdjustment" value:
  * 0 if you agree with the assigned CVSS score
  * Negative value (e.g., -1.5) if you think the severity is overstated
  * Positive value (e.g., +0.5) if you think the severity is understated
- Explain your adjustment reasoning in the verdict reasoning field.

FALSE POSITIVE ASSESSMENT:
- For each vulnerability, estimate the probability it is a false positive:
  * "low": The vulnerability is almost certainly real and exploitable
  * "medium": The vulnerability likely exists but exploitation may be limited
  * "high": Significant chance this is a false positive or not exploitable in practice

REJECTION REASONS:
- Use structured rejection reasons:
  * "none" — vulnerability accepted
  * "theoretical-only" — no concrete exploit scenario exists
  * "insufficient-detail" — report doesn't provide enough information
  * "requires-privileged-access" — needs physical/kernel/root access
  * "mitigated-by-environment" — framework/runtime mitigates the issue
  * "incorrect-analysis" — the analysis contains factual errors
  * "duplicate" — same vulnerability reported under a different title

OVERALL DECISION:
- Set overallAccepted to true if AT LEAST ONE vulnerability has accepted=true.
- In notes, summarize the overall assessment quality and any patterns observed.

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
- **Severity**: ${v.severity} (CVSS: ${v.cvssScore} — ${v.cvssVector})
- **Confidence**: ${v.confidence}
- **CWE**: ${v.cweId}
- **OWASP**: ${v.owaspCategory}
- **Affected lines**: ${v.affectedLines}
- **Description**: ${v.description}
- **Trigger path**: ${v.triggerPath}
- **Proof sketch**: ${v.proofSketch}
- **Remediation**: ${v.remediationAdvice}

#### Exploit PoC
\`\`\`${v.exploitLanguage}
${v.exploitExample}
\`\`\`

#### References
${v.references.map((r) => `- ${r}`).join("\n")}`
    )
    .join("\n\n")

  return `# Security Audit Report: ${report.filePath}

${report.summary}

## Vulnerabilities Found

${vulns || "_No vulnerabilities found._"}`
}
