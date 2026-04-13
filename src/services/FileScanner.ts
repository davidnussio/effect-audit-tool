import { Context, Stream } from "effect"
import type { PlatformError } from "@effect/platform/Error"

export class FileScanner extends Context.Tag("FileScanner")<
  FileScanner,
  {
    readonly scan: (
      rootDir: string,
      extensions: ReadonlyArray<string>
    ) => Stream.Stream<string, PlatformError>
  }
>() {}
