import { FileSystem } from "@effect/platform"
import { Layer, Effect } from "effect"
import { ReportStore } from "./ReportStore.js"

export const ReportStoreLive = Layer.effect(
  ReportStore,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem

    yield* fs.makeDirectory("reports/pending", { recursive: true })
    yield* fs.makeDirectory("reports/validated", { recursive: true })
    yield* fs.makeDirectory("reports/remediation", { recursive: true })

    return ReportStore.of({
      writePending: (name, content) =>
        fs.writeFileString(`reports/pending/${name}`, content),

      moveToValidated: (name) =>
        fs.rename(`reports/pending/${name}`, `reports/validated/${name}`),

      removePending: (name) =>
        fs.remove(`reports/pending/${name}`),

      writeJson: (name, data) =>
        fs.writeFileString(
          `reports/${name}`,
          JSON.stringify(data, null, 2)
        ),

      writeSarif: (data) =>
        fs.writeFileString(
          "reports/audit-results.sarif.json",
          JSON.stringify(data, null, 2)
        ),

      writeSummary: (content) =>
        fs.writeFileString("reports/SUMMARY.md", content),

      writeRemediation: (name, content) =>
        fs.writeFileString(`reports/remediation/${name}`, content)
    })
  })
)
