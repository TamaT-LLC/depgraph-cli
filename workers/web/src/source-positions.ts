export interface SourcePosition {
  line: number;
  column: number;
}

export type SourceSpan = {
  start_line: number;
  start_column: number;
  end_line: number;
  end_column: number;
};

let lastLineStartsSource = "";
let lastLineStartsValue: number[] = [0];

export function sourceLineStarts(source: string): number[] {
  if (source === lastLineStartsSource) return lastLineStartsValue;
  const starts = [0];
  let index = source.indexOf("\n");
  while (index !== -1) {
    starts.push(index + 1);
    index = source.indexOf("\n", index + 1);
  }
  lastLineStartsSource = source;
  lastLineStartsValue = starts;
  return starts;
}

export function sourcePositionFromLineStarts(starts: readonly number[], offset: number): SourcePosition {
  let low = 0;
  let high = starts.length;
  while (low + 1 < high) {
    const middle = (low + high) >>> 1;
    if (starts[middle]! <= offset) low = middle;
    else high = middle;
  }
  return { line: low + 1, column: offset - starts[low]! + 1 };
}

export function sourcePosition(source: string, offset: number): SourcePosition {
  const clamped = Math.max(0, Math.min(source.length, offset));
  return sourcePositionFromLineStarts(sourceLineStarts(source), clamped);
}

/** The offset of a position that the Astro compiler reports. */
export function sourceOffset(source: string, { line, column }: SourcePosition): number {
  const lineStart = sourceLineStarts(source)[line - 1] ?? source.length;
  return Math.min(source.length, lineStart + Math.max(0, column - 1));
}

export function sourceSpanFromLineStarts(
  starts: readonly number[],
  startOffset: number,
  endOffset: number,
): SourceSpan {
  const start = sourcePositionFromLineStarts(starts, startOffset);
  const end = sourcePositionFromLineStarts(starts, endOffset);
  return {
    start_line: start.line,
    start_column: start.column,
    end_line: end.line,
    end_column: end.column,
  };
}

export function sourceSpan(source: string, startOffset: number, endOffset: number): SourceSpan {
  const starts = sourceLineStarts(source);
  const clampedStart = Math.max(0, Math.min(source.length, startOffset));
  const clampedEnd = Math.max(0, Math.min(source.length, endOffset));
  return sourceSpanFromLineStarts(starts, clampedStart, clampedEnd);
}

export function nodeSourceSpan(
  source: string,
  node: { getStart(): number; getEnd(): number },
): SourceSpan {
  return sourceSpan(source, node.getStart(), node.getEnd());
}
