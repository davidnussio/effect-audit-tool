import { Database } from "bun:sqlite"
import { Layer, Effect } from "effect"
import { HistoryStore } from "./HistoryStore.js"

export const HistoryStoreLive = Layer.sync(HistoryStore, () => {
  const db = new Database("audit-history.sqlite")
  db.run(`
    CREATE TABLE IF NOT EXISTS history (
      file_path TEXT NOT NULL,
      file_hash TEXT NOT NULL,
      analyzed_at TEXT DEFAULT (datetime('now')),
      PRIMARY KEY (file_path, file_hash)
    )
  `)

  return HistoryStore.of({
    wasAnalyzed: (filePath, hash) =>
      Effect.sync(() => {
        const row = db
          .query("SELECT 1 FROM history WHERE file_path = ? AND file_hash = ?")
          .get(filePath, hash)
        return row !== null
      }),

    markAnalyzed: (filePath, hash) =>
      Effect.sync(() => {
        db.run(
          "INSERT OR IGNORE INTO history (file_path, file_hash) VALUES (?, ?)",
          [filePath, hash]
        )
      })
  })
})
