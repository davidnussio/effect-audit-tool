import { Effect, Stream, pipe, Console, Schedule, Chunk } from "effect"
import { FileSystem } from "@effect/platform"
import { AiError } from "@effect/ai/AiError"
import { FileScanner } from "./services/FileScanner.js"
import { ReportStore } from "./services/ReportStore.js"
import { triage } from "./phases/Phase1Triage.js"
import { audit } from "./phases/Phase2Audit.js"
import { validate } from "./phases/Phase3Validate.js"
import { formatReportAsMarkdown } from "./phases/Phase3Validate.js"
import { remediate, formatRemediationAsMarkdown } from "./phases/Phase4Remediate.js"
import { toSarif, toJson } from "./services/SarifExporter.js"
import { SEVERITY_ORDER } from "./config.js"
import type { AuditReport } from "./schemas/AuditReport.js"
import type { OutputFormat, SeverityLevel } from "./config.js"

const retryPolicy = Schedule.intersect(
  Schedule.recurs(2),
  Schedule.exponential("2 seconds")
).pipe(
  Schedule.whileInput((error: unknown) => {
    // Don't retry client errors (400) — they won't succeed on retry
    if (AiError.is(error) && error.cause instanceof Error) {
      const msg = error.cause.message
      if (msg.includes("(400") || msg.includes("StatusCode: 4")) return false
    }
    return true
  })
)

const formatError = (error: unknown): string => {
  if (AiError.is(error)) {
    const cause = error.cause
    if (cause instanceof Error) return `${error.message} — ${cause.message}`
    if (cause !== undefined) return `${error.message} — ${JSON.stringify(cause)}`
    return error.message
  }
  if (error instanceof Error) return error.message
  return String(error)
}

const computeHash = (content: string): string => {
  const hasher = new Bun.CryptoHasher("sha256")
  hasher.update(content)
  return hasher.digest("hex")
}

const meetsMinSeverity = (
  severity: string,
  minSeverity: SeverityLevel
): boolean => {
  const order = SEVERITY_ORDER[severity as SeverityLevel] ?? 0
  const minOrder = SEVERITY_ORDER[minSeverity] ?? 0
  return order >= minOrder
}

// ── Pipeline Statistics ──

interface PipelineStats {
  filesScanned: number
  filesTriaged: number
  filesAudited: number
  filesValidated: number
  filesRejected: number
  filesSkipped: number
  filesErrored: number
  validatedReports: AuditReport[]
  startTime: number
}

const generateSummary = (stats: PipelineStats, provider: string, model: string): string => {
  const elapsed = ((Date.now() - stats.startTime) / 1000).toFixed(1)

  const allVulns = stats.validatedReports.flatMap((r) => r.vulnerabilities)
  const bySeverity = {
    critical: allVulns.filter((v) => v.severity === "critical").length,
    high: allVulns.filter((v) => v.severity === "high").length,
    medium: allVulns.filter((v) => v.severity === "medium").length,
    low: allVulns.filter((v) => v.severity === "low").length
  }

  // OWASP category breakdown
  const owaspCounts = new Map<string, number>()
  for (const v of allVulns) {
    const cat = v.owaspCategory
    owaspCounts.set(cat, (owaspCounts.get(cat) ?? 0) + 1)
  }
  const owaspSection = Array.from(owaspCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([cat, count]) => `| ${cat} | ${count} |`)
    .join("\n")

  // CWE breakdown (top 10)
  const cweCounts = new Map<string, number>()
  for (const v of allVulns) {
    cweCounts.set(v.cweId, (cweCounts.get(v.cweId) ?? 0) + 1)
  }
  const cweSection = Array.from(cweCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([cwe, count]) => `| ${cwe} | ${count} |`)
    .join("\n")

  // Top risk files by cumulative CVSS
  const fileRisks = stats.validatedReports
    .map((r) => ({
      filePath: r.filePath,
      vulnCount: r.vulnerabilities.length,
      totalCvss: r.vulnerabilities.reduce((sum, v) => sum + v.cvssScore, 0),
      maxCvss: Math.max(...r.vulnerabilities.map((v) => v.cvssScore), 0)
    }))
    .sort((a, b) => b.totalCvss - a.totalCvss)
    .slice(0, 10)

  const fileRiskSection = fileRisks
    .map(
      (f) =>
        `| \`${f.filePath}\` | ${f.vulnCount} | ${f.totalCvss.toFixed(1)} | ${f.maxCvss.toFixed(1)} |`
    )
    .join("\n")

  // Severity bar chart (text)
  const maxCount = Math.max(bySeverity.critical, bySeverity.high, bySeverity.medium, bySeverity.low, 1)
  const bar = (count: number) => "█".repeat(Math.ceil((count / maxCount) * 20))

  return `# 🛡️ Security Audit Summary

## Pipeline Statistics

| Metric | Value |
|--------|-------|
| Files scanned | ${stats.filesScanned} |
| Files triaged → deep scan | ${stats.filesTriaged} |
| Files audited (findings) | ${stats.filesAudited} |
| Files validated ✓ | ${stats.filesValidated} |
| Files rejected ✗ | ${stats.filesRejected} |
| Files skipped (clean/cached) | ${stats.filesSkipped} |
| Files errored | ${stats.filesErrored} |
| Total vulnerabilities | ${allVulns.length} |
| Time elapsed | ${elapsed}s |
| Provider | ${provider} |
| Model | ${model} |

## Severity Breakdown

| Severity | Count | Distribution |
|----------|-------|-------------|
| 🔴 Critical | ${bySeverity.critical} | ${bar(bySeverity.critical)} |
| 🟠 High | ${bySeverity.high} | ${bar(bySeverity.high)} |
| 🟡 Medium | ${bySeverity.medium} | ${bar(bySeverity.medium)} |
| 🔵 Low | ${bySeverity.low} | ${bar(bySeverity.low)} |

## OWASP Top 10 Distribution

| Category | Count |
|----------|-------|
${owaspSection || "| _No findings_ | 0 |"}

## Top CWEs

| CWE ID | Count |
|--------|-------|
${cweSection || "| _No findings_ | 0 |"}

## Top Risk Files (by cumulative CVSS)

| File | Vulns | Total CVSS | Max CVSS |
|------|-------|-----------|----------|
${fileRiskSection || "| _No findings_ | 0 | 0.0 | 0.0 |"}

---
_Generated by effect-security-audit v2.0.0_
`
}

// ── Pipeline Options ──

export interface PipelineOptions {
  readonly repoPath: string
  readonly concurrency: number
  readonly fresh: boolean
  readonly minSeverity: SeverityLevel
  readonly enableRemediation: boolean
  readonly outputFormat: OutputFormat
  readonly provider: string
  readonly model: string
  readonly extensions: ReadonlyArray<string>
}

export const runPipeline = (options: PipelineOptions) =>
  Effect.gen(function* () {
    const scanner = yield* FileScanner
    const fs = yield* FileSystem.FileSystem
    const reports = yield* ReportStore

    const stats: PipelineStats = {
      filesScanned: 0,
      filesTriaged: 0,
      filesAudited: 0,
      filesValidated: 0,
      filesRejected: 0,
      filesSkipped: 0,
      filesErrored: 0,
      validatedReports: [],
      startTime: Date.now()
    }

    if (options.fresh) {
      yield* Console.log("[FRESH] Ignoring analysis history — re-scanning all files")
    }

    const results = yield* pipe(
      scanner.scan(options.repoPath, options.extensions),
      Stream.mapEffect(
        (filePath) =>
          Effect.gen(function* () {
            stats.filesScanned++
            const source = yield* fs.readFileString(filePath)
            const hash = computeHash(source)

            // ── Phase 1: Triage ──
            const triageResult = yield* triage(filePath, source, hash, options.fresh).pipe(
              Effect.retry(retryPolicy),
              Effect.catchTag("TriageSkipped", () => Effect.succeed(null))
            )
            if (!triageResult || !triageResult.shouldDeepScan) {
              stats.filesSkipped++
              yield* Console.log(`[SKIP] ${filePath}`)
              return null
            }
            stats.filesTriaged++
            yield* Console.log(`[TRIAGE] ${filePath} → deep scan (${triageResult.riskAreas.length} risk areas)`)

            // ── Phase 2: Deep Audit ──
            const report = yield* audit(filePath, source, triageResult).pipe(
              Effect.retry(retryPolicy)
            )

            // Filter by minimum severity
            const filteredVulns = report.vulnerabilities.filter((v) =>
              meetsMinSeverity(v.severity, options.minSeverity)
            )

            if (filteredVulns.length === 0) {
              stats.filesSkipped++
              yield* Console.log(`[AUDIT] ${filePath} → clean (or below min severity)`)
              return null
            }

            const filteredReport: AuditReport = { ...report, vulnerabilities: filteredVulns as unknown as AuditReport["vulnerabilities"] }
            stats.filesAudited++

            const reportName = filePath.replace(/[\/\\]/g, "_") + ".md"
            yield* reports.writePending(
              reportName,
              formatReportAsMarkdown(filteredReport)
            )
            const avgCvss = (
              filteredVulns.reduce((s, v) => s + v.cvssScore, 0) / filteredVulns.length
            ).toFixed(1)
            yield* Console.log(
              `[AUDIT] ${filePath} → ${filteredVulns.length} finding(s), avg CVSS: ${avgCvss}`
            )

            // ── Phase 3: Red Team Validation ──
            const validation = yield* validate(filteredReport).pipe(
              Effect.retry(retryPolicy)
            )

            if (validation.overallAccepted) {
              yield* reports.moveToValidated(reportName)
              stats.filesValidated++
              stats.validatedReports.push(filteredReport)
              yield* Console.log(`[VALIDATED] ${filePath} ✓`)

              // ── Phase 4: Remediation (optional) ──
              if (options.enableRemediation) {
                yield* Console.log(`[REMEDIATE] ${filePath} → generating fixes...`)
                const remResult = yield* remediate(filteredReport, source).pipe(
                  Effect.retry(retryPolicy),
                  Effect.catchAll((error) =>
                    Console.error(
                      `[REMEDIATE-ERROR] ${filePath}: ${formatError(error)}`
                    ).pipe(Effect.as(null))
                  )
                )
                if (remResult) {
                  const remName = filePath.replace(/[\/\\]/g, "_") + ".remediation.md"
                  yield* reports.writeRemediation(
                    remName,
                    formatRemediationAsMarkdown(remResult)
                  )
                  yield* Console.log(`[REMEDIATE] ${filePath} ✓ — ${remResult.remediations.length} fix(es)`)
                }
              }

              return filteredReport
            } else {
              yield* reports.removePending(reportName)
              stats.filesRejected++
              yield* Console.log(
                `[REJECTED] ${filePath} ✗ — ${validation.notes}`
              )
              return null
            }
          }).pipe(
            Effect.catchAll((error) => {
              stats.filesErrored++
              return Console.error(`[ERROR] ${filePath}: ${formatError(error)}`).pipe(
                Effect.as(null)
              )
            })
          ),
        { concurrency: options.concurrency }
      ),
      Stream.filter((r): r is AuditReport => r !== null) as any,
      Stream.runCollect
    )

    const validatedReports: readonly AuditReport[] = Chunk.toArray(results) as readonly AuditReport[]

    // ── Output Generation ──
    const format = options.outputFormat

    // Always generate markdown summary
    const summary = generateSummary(stats, options.provider, options.model)
    yield* reports.writeSummary(summary)
    yield* Console.log("\n" + summary)

    // JSON output
    if (format === "json" || format === "all") {
      yield* reports.writeJson("audit-results.json", toJson(validatedReports))
      yield* Console.log("[OUTPUT] reports/audit-results.json")
    }

    // SARIF output
    if (format === "sarif" || format === "all") {
      yield* reports.writeSarif(toSarif(validatedReports))
      yield* Console.log("[OUTPUT] reports/audit-results.sarif.json")
    }

    yield* Console.log(
      `\nPipeline complete. ${validatedReports.length} validated report(s).`
    )
  })
