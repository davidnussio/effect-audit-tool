import { Effect } from "effect"
import { AiLanguageModel } from "@effect/ai"
import { RemediationResult } from "../schemas/RemediationResult.js"
import type { AuditReport } from "../schemas/AuditReport.js"

const SYSTEM_PROMPT = `You are a senior security engineer specializing in secure code remediation.
Given a security audit report with validated vulnerabilities, your job is to generate
concrete, actionable fixes for each vulnerability.

INSTRUCTIONS:
1. For each vulnerability, provide:
   - A "fixDiff" showing the exact code changes needed (in unified diff format)
   - An "explanation" of WHY the fix works and what vulnerability it addresses
   - "bestPractices": a list of general best practices related to this class of vulnerability
   - "alternativeApproaches": ranked alternative fix strategies

2. Fix quality requirements:
   - Fixes must be CONCRETE — show actual code, not pseudocode
   - Use the same programming language as the vulnerable file
   - Prefer standard library or well-maintained security libraries (e.g., bcrypt for hashing,
     jose for JWT, parameterized queries for SQL)
   - Avoid over-engineering: the fix should be minimal but complete

3. Alternative approaches:
   - For each vulnerability, suggest 1-3 alternative approaches
   - Rank by securityLevel: "strong" (best defense), "moderate" (acceptable), "minimal" (basic)
   - Include tradeoffs (performance, complexity, dependencies)

4. Overall security posture:
   - Provide a brief assessment of the file's overall security posture after remediation
   - Highlight any systemic issues (e.g., "this codebase needs a security review of all auth flows")

Respond EXCLUSIVELY in valid JSON conforming to the provided schema.`

export const remediate = (report: AuditReport, sourceCode: string) =>
  Effect.gen(function* () {
    const context = `## Audit Report
${JSON.stringify(
  {
    filePath: report.filePath,
    vulnerabilities: report.vulnerabilities.map((v) => ({
      title: v.title,
      cweId: v.cweId,
      severity: v.severity,
      cvssScore: v.cvssScore,
      description: v.description,
      affectedLines: v.affectedLines,
      remediationAdvice: v.remediationAdvice
    }))
  },
  null,
  2
)}

## Source code: ${report.filePath}
\`\`\`
${sourceCode}
\`\`\``

    const response = yield* AiLanguageModel.generateObject({
      prompt: context,
      system: SYSTEM_PROMPT,
      schema: RemediationResult
    })

    return response.value
  })

export const formatRemediationAsMarkdown = (result: RemediationResult): string => {
  const entries = result.remediations
    .map(
      (r, i) => `### ${i + 1}. Fix: ${r.vulnTitle}

#### Code Changes
\`\`\`diff
${r.fixDiff}
\`\`\`

#### Explanation
${r.explanation}

#### Best Practices
${r.bestPractices.map((bp) => `- ${bp}`).join("\n")}

#### Alternative Approaches
${r.alternativeApproaches
  .map(
    (a) =>
      `- **[${a.securityLevel.toUpperCase()}]** ${a.approach}\n  _Tradeoffs_: ${a.tradeoffs}`
  )
  .join("\n")}`
    )
    .join("\n\n---\n\n")

  return `# Remediation Report: ${result.filePath}

## Overall Security Posture
${result.overallSecurityPosture}

## Recommended Fixes

${entries || "_No remediations needed._"}`
}
