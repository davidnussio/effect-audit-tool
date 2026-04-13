import { Effect, Stream, pipe, Console, Schedule } from "effect"
import { FileSystem } from "@effect/platform"
import { AiError } from "@effect/ai/AiError"
import { FileScanner } from "./services/FileScanner.js"
import { ReportStore } from "./services/ReportStore.js"
import { triage } from "./phases/Phase1Triage.js"
import { audit } from "./phases/Phase2Audit.js"
import { validate } from "./phases/Phase3Validate.js"
import { formatReportAsMarkdown } from "./phases/Phase3Validate.js"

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

export const runPipeline = (repoPath: string, concurrency: number = 3, fresh: boolean = false) =>
  Effect.gen(function* () {
    const scanner = yield* FileScanner
    const fs = yield* FileSystem.FileSystem
    const reports = yield* ReportStore

    if (fresh) {
      yield* Console.log("[FRESH] Ignoring analysis history — re-scanning all files")
    }

    const extensions = [".c", ".cpp", ".h", ".rs", ".go", ".ts", ".java"]

    const results = yield* pipe(
      scanner.scan(repoPath, extensions),
      Stream.mapEffect(
        (filePath) =>
          Effect.gen(function* () {
            const source = yield* fs.readFileString(filePath)
            const hash = computeHash(source)

            // ── Phase 1: Triage ──
            const triageResult = yield* triage(filePath, source, hash, fresh).pipe(
              Effect.retry(retryPolicy),
              Effect.catchTag("TriageSkipped", () => Effect.succeed(null))
            )
            if (!triageResult || !triageResult.shouldDeepScan) {
              yield* Console.log(`[SKIP] ${filePath}`)
              return null
            }
            yield* Console.log(`[TRIAGE] ${filePath} → deep scan`)

            // ── Phase 2: Deep Audit ──
            const report = yield* audit(filePath, source, triageResult).pipe(
              Effect.retry(retryPolicy)
            )
            if (report.vulnerabilities.length === 0) {
              yield* Console.log(`[AUDIT] ${filePath} → clean`)
              return null
            }

            const reportName = filePath.replace(/[\/\\]/g, "_") + ".md"
            yield* reports.writePending(
              reportName,
              formatReportAsMarkdown(report)
            )
            yield* Console.log(
              `[AUDIT] ${filePath} → ${report.vulnerabilities.length} finding(s)`
            )

            // ── Phase 3: Red Team Validation ──
            const validation = yield* validate(report).pipe(
              Effect.retry(retryPolicy)
            )

            if (validation.overallAccepted) {
              yield* reports.moveToValidated(reportName)
              yield* Console.log(`[VALIDATED] ${filePath} ✓`)
              return `reports/validated/${reportName}`
            } else {
              yield* reports.removePending(reportName)
              yield* Console.log(
                `[REJECTED] ${filePath} ✗ — ${validation.notes}`
              )
              return null
            }
          }).pipe(
            Effect.catchAll((error) =>
              Console.error(`[ERROR] ${filePath}: ${formatError(error)}`).pipe(
                Effect.as(null)
              )
            )
          ),
        { concurrency }
      ),
      Stream.filter((r): r is string => r !== null),
      Stream.runCollect
    )

    yield* Console.log(
      `\nPipeline complete. ${results.length} validated report(s).`
    )
  })
