import type { Writable } from "node:stream";

function flushOutput(stream: Writable): Promise<void> {
  return new Promise((resolve) => {
    const finished = (): void => {
      resolve();
    };
    stream.once("error", finished);
    stream.write("", finished);
  });
}

async function writeStdoutChunk(chunk: string): Promise<void> {
  if (process.stdout.write(chunk)) return;
  await new Promise<void>((resolve, reject) => {
    const cleanup = (): void => {
      process.stdout.off("drain", drained);
      process.stdout.off("error", failed);
    };
    const drained = (): void => {
      cleanup();
      resolve();
    };
    const failed = (error: Error): void => {
      cleanup();
      reject(error);
    };
    process.stdout.once("drain", drained);
    process.stdout.once("error", failed);
  });
}

export async function writeNdjsonEvents(events: Iterable<unknown>): Promise<void> {
  const chunks: string[] = [];
  let chunkLength = 0;
  for (const event of events) {
    const line = `${JSON.stringify(event)}\n`;
    chunks.push(line);
    chunkLength += line.length;
    if (chunkLength >= 256 * 1024) {
      await writeStdoutChunk(chunks.join(""));
      chunks.length = 0;
      chunkLength = 0;
    }
  }
  if (chunks.length > 0) await writeStdoutChunk(chunks.join(""));
}

/** Fatal compiler failures have already reaped their child process. */
export async function exitWorkerAfterFlushing(code: number): Promise<never> {
  process.exitCode = code;
  await Promise.all([flushOutput(process.stdout), flushOutput(process.stderr)]);
  // A disposed upstream JSON-RPC reader can retain its partial-frame timer.
  // This worker has no more work after a fatal error; terminate only after
  // its protocol result and stderr have reached their write callbacks.
  process.exit(code);
}
