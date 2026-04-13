import { FileSystem } from "@effect/platform"
import { Layer, Effect, Stream, pipe } from "effect"
import type { PlatformError } from "@effect/platform/Error"
import { FileScanner } from "./FileScanner.js"

export const FileScannerLive = Layer.effect(
  FileScanner,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem

    const walkDir = (dir: string): Stream.Stream<string, PlatformError> =>
      pipe(
        Stream.fromEffect(fs.readDirectory(dir)),
        Stream.flatMap((entries) => Stream.fromIterable(entries)),
        Stream.mapEffect((entry) =>
          Effect.gen(function* () {
            const fullPath = `${dir}/${entry}`
            const stat = yield* fs.stat(fullPath)
            return { path: fullPath, isDirectory: stat.type === "Directory" }
          })
        ),
        Stream.flatMap(({ path, isDirectory }) =>
          isDirectory ? walkDir(path) : Stream.succeed(path)
        )
      )

    return FileScanner.of({
      scan: (rootDir, extensions) =>
        pipe(
          walkDir(rootDir),
          Stream.filter((path) =>
            extensions.some((ext) => path.endsWith(ext))
          )
        )
    })
  })
)
