import type { AuditReport, Vulnerability } from "../schemas/AuditReport.js"

/**
 * SARIF 2.1.0 exporter for security audit reports.
 * Compatible with GitHub Code Scanning, VS Code SARIF Viewer, Azure DevOps.
 *
 * @see https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
 */

interface SarifLog {
  readonly $schema: string
  readonly version: string
  readonly runs: readonly SarifRun[]
}

interface SarifRun {
  readonly tool: { readonly driver: SarifDriver }
  readonly results: readonly SarifResult[]
}

interface SarifDriver {
  readonly name: string
  readonly version: string
  readonly informationUri: string
  readonly rules: readonly SarifRule[]
}

interface SarifRule {
  readonly id: string
  readonly name: string
  readonly shortDescription: { readonly text: string }
  readonly fullDescription: { readonly text: string }
  readonly helpUri: string
  readonly properties: {
    readonly tags: readonly string[]
  }
  readonly defaultConfiguration: {
    readonly level: "error" | "warning" | "note"
  }
}

interface SarifResult {
  readonly ruleId: string
  readonly ruleIndex: number
  readonly level: "error" | "warning" | "note"
  readonly message: { readonly text: string }
  readonly locations: readonly SarifLocation[]
  readonly properties: Record<string, unknown>
}

interface SarifLocation {
  readonly physicalLocation: {
    readonly artifactLocation: { readonly uri: string }
    readonly region?: {
      readonly startLine?: number
      readonly endLine?: number
    }
  }
}

const severityToLevel = (severity: string): "error" | "warning" | "note" => {
  switch (severity) {
    case "critical":
    case "high":
      return "error"
    case "medium":
      return "warning"
    case "low":
      return "note"
    default:
      return "warning"
  }
}

const parseLinesRange = (
  affectedLines: string
): { startLine?: number; endLine?: number } => {
  // Try patterns like "Lines 44-61", "Lines 53-57, 73-80", "44-61"
  const match = affectedLines.match(/(\d+)(?:\s*[-–]\s*(\d+))?/)
  if (!match) return {}
  const startLine = parseInt(match[1]!, 10)
  const endLine = match[2] ? parseInt(match[2], 10) : startLine
  return { startLine, endLine }
}

const buildCweUri = (cweId: string): string => {
  const num = cweId.replace(/^CWE-/i, "")
  if (/^\d+$/.test(num)) {
    return `https://cwe.mitre.org/data/definitions/${num}.html`
  }
  return "https://cwe.mitre.org/"
}

const buildRule = (vuln: Vulnerability, index: number): SarifRule => {
  const ruleId = vuln.cweId !== "N/A" ? vuln.cweId : `CUSTOM-${index + 1}`
  const tags: string[] = [vuln.severity, vuln.owaspCategory]
  if (vuln.confidence) tags.push(`confidence:${vuln.confidence}`)

  return {
    id: ruleId,
    name: vuln.title.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 100),
    shortDescription: { text: vuln.title },
    fullDescription: { text: vuln.description },
    helpUri: buildCweUri(vuln.cweId),
    properties: { tags },
    defaultConfiguration: { level: severityToLevel(vuln.severity) }
  }
}

const buildResult = (
  vuln: Vulnerability,
  ruleIndex: number,
  filePath: string
): SarifResult => {
  const region = parseLinesRange(vuln.affectedLines)
  const ruleId = vuln.cweId !== "N/A" ? vuln.cweId : `CUSTOM-${ruleIndex + 1}`

  return {
    ruleId,
    ruleIndex,
    level: severityToLevel(vuln.severity),
    message: {
      text: `${vuln.title}\n\nTrigger path: ${vuln.triggerPath}\n\nRemediation: ${vuln.remediationAdvice}`
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: filePath },
          ...(region.startLine ? { region } : {})
        }
      }
    ],
    properties: {
      severity: vuln.severity,
      cvssScore: vuln.cvssScore,
      cvssVector: vuln.cvssVector,
      confidence: vuln.confidence,
      owaspCategory: vuln.owaspCategory,
      proofSketch: vuln.proofSketch
    }
  }
}

export const toSarif = (reports: readonly AuditReport[]): SarifLog => {
  const allVulns: Array<{ vuln: Vulnerability; filePath: string }> = []
  for (const report of reports) {
    for (const vuln of report.vulnerabilities) {
      allVulns.push({ vuln, filePath: report.filePath })
    }
  }

  const rules = allVulns.map(({ vuln }, i) => buildRule(vuln, i))
  const results = allVulns.map(({ vuln, filePath }, i) =>
    buildResult(vuln, i, filePath)
  )

  return {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "effect-security-audit",
            version: "2.0.0",
            informationUri:
              "https://github.com/davidnussio/effect-audit-tool",
            rules
          }
        },
        results
      }
    ]
  }
}

export const toJson = (
  reports: readonly AuditReport[]
): Record<string, unknown> => ({
  tool: "effect-security-audit",
  version: "2.0.0",
  timestamp: new Date().toISOString(),
  totalFiles: reports.length,
  totalVulnerabilities: reports.reduce(
    (sum, r) => sum + r.vulnerabilities.length,
    0
  ),
  severityBreakdown: {
    critical: reports.reduce(
      (sum, r) =>
        sum + r.vulnerabilities.filter((v) => v.severity === "critical").length,
      0
    ),
    high: reports.reduce(
      (sum, r) =>
        sum + r.vulnerabilities.filter((v) => v.severity === "high").length,
      0
    ),
    medium: reports.reduce(
      (sum, r) =>
        sum + r.vulnerabilities.filter((v) => v.severity === "medium").length,
      0
    ),
    low: reports.reduce(
      (sum, r) =>
        sum + r.vulnerabilities.filter((v) => v.severity === "low").length,
      0
    )
  },
  reports: reports.map((r) => ({
    filePath: r.filePath,
    summary: r.summary,
    vulnerabilities: r.vulnerabilities.map((v) => ({
      title: v.title,
      cweId: v.cweId,
      severity: v.severity,
      cvssScore: v.cvssScore,
      cvssVector: v.cvssVector,
      confidence: v.confidence,
      owaspCategory: v.owaspCategory,
      description: v.description,
      triggerPath: v.triggerPath,
      affectedLines: v.affectedLines,
      remediationAdvice: v.remediationAdvice,
      references: v.references
    }))
  }))
})
