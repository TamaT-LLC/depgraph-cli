//! Reading a worker's protocol stream while the worker still writes it.

use std::{io, iter, sync::mpsc};

use tokio::io::{AsyncRead, AsyncReadExt};

/// How large the blocks of lines are that threads decode. A longer line has a
/// block of its own.
const BLOCK_BYTES: usize = 64 * 1024;

/// How much of a stream has to arrive before decoding it takes other threads.
pub(super) const MIN_PARALLEL_BYTES: usize = 8 * BLOCK_BYTES;

/// Where to cut `bytes` for a block of whole lines, if it is large enough.
fn block_end(bytes: &[u8]) -> Option<usize> {
    let tail = bytes.get(BLOCK_BYTES - 1..)?;
    let line_break = tail.iter().position(|byte| *byte == b'\n')?;
    Some(BLOCK_BYTES + line_break)
}

/// Cuts a stream into blocks of whole lines.
pub(super) fn line_blocks(mut stream: &[u8]) -> impl Iterator<Item = &[u8]> {
    iter::from_fn(move || {
        let end = block_end(stream).unwrap_or(stream.len());
        let block = stream.split_off(..end)?;
        (!block.is_empty()).then_some(block)
    })
}

/// Sends the first `limit` bytes of `reader` to `blocks` in blocks of whole
/// lines, and returns whether there were more. It reads everything, also after
/// the receiver is gone: a worker must be able to finish writing.
pub(super) async fn send_blocks(
    mut reader: impl AsyncRead + Unpin,
    limit: usize,
    blocks: mpsc::Sender<Vec<u8>>,
) -> io::Result<((), bool)> {
    let mut chunk = vec![0; BLOCK_BYTES];
    let mut waiting = Vec::new();
    let mut remaining = limit;
    let mut truncated = false;
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        let kept = &chunk[..read.min(remaining)];
        remaining -= kept.len();
        truncated |= kept.len() < read;
        let last_line_break = kept.iter().rposition(|byte| *byte == b'\n');
        waiting.extend_from_slice(kept);
        if let Some(line_break) = last_line_break
            && waiting.len() >= BLOCK_BYTES
        {
            let unfinished_line = waiting.split_off(waiting.len() - kept.len() + line_break + 1);
            let _ = blocks.send(std::mem::replace(&mut waiting, unfinished_line));
        }
    }
    let _ = blocks.send(waiting);
    Ok(((), truncated))
}

/// The lines of a block that are not blank, with their place among all of its
/// lines.
pub(super) struct DecodedBlock<T> {
    lines: Vec<(usize, T)>,
    line_breaks: usize,
}

pub(super) fn decode_lines<T>(block: &[u8], mut decode: impl FnMut(&[u8]) -> T) -> DecodedBlock<T> {
    let mut lines = Vec::new();
    let mut line_breaks = 0;
    for (place, line) in block.split(|byte| *byte == b'\n').enumerate() {
        line_breaks = place;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.iter().all(u8::is_ascii_whitespace) {
            lines.push((place, decode(line)));
        }
    }
    DecodedBlock { lines, line_breaks }
}

/// The lines of all blocks, numbered from 1.
pub(super) fn numbered_lines<T>(
    blocks: impl Iterator<Item = DecodedBlock<T>>,
) -> impl Iterator<Item = (usize, T)> {
    let mut first_line = 1;
    blocks.flat_map(move |block| {
        let start = first_line;
        first_line += block.line_breaks;
        let lines = block.lines.into_iter();
        lines.map(move |(place, line)| (start + place, line))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines of many lengths, blank ones and one longer than a block.
    fn stream(end: &str) -> Vec<u8> {
        let lines = (0..4_000).map(|line| match line % 7 {
            0 => " \r\n".to_owned(),
            1 => format!("{line}\r\n"),
            _ if line == 2_000 => format!("{}\n", "long".repeat(BLOCK_BYTES)),
            _ => format!("{line}{}\n", "x".repeat(line % 90)),
        });
        let mut stream = lines.collect::<String>();
        stream.push_str(end);
        stream.into_bytes()
    }

    fn numbered<'a>(blocks: impl Iterator<Item = &'a [u8]>) -> Vec<(usize, Vec<u8>)> {
        numbered_lines(blocks.map(|block| decode_lines(block, <[u8]>::to_vec))).collect()
    }

    fn expected(stream: &[u8]) -> Vec<(usize, Vec<u8>)> {
        numbered(std::iter::once(stream))
    }

    #[test]
    fn blocks_hold_whole_lines_with_their_numbers() {
        for end in ["", "unfinished", "\n\n"] {
            let stream = stream(end);
            let blocks = line_blocks(&stream).collect::<Vec<_>>();
            assert!(blocks.len() > 3);
            assert_eq!(blocks.concat(), stream);
            let (_, whole) = blocks.split_last().expect("blocks");
            assert!(whole.iter().all(|block| block.ends_with(b"\n")));
            assert_eq!(numbered(blocks.into_iter()), expected(&stream));
        }
        let lines = expected(b"a\n\n \nb\r\nc");
        assert_eq!(
            lines,
            [(1, b"a".to_vec()), (4, b"b".into()), (5, b"c".into())]
        );
        assert_eq!(line_blocks(b"").count(), 0);
    }

    #[tokio::test]
    async fn output_is_sent_while_it_arrives_up_to_the_limit() -> io::Result<()> {
        let stream = stream("unfinished");
        for limit in [usize::MAX, stream.len(), stream.len() - 1, 100_000, 0] {
            let (sender, receiver) = mpsc::channel();
            let ((), truncated) = send_blocks(stream.as_slice(), limit, sender).await?;
            assert_eq!(truncated, limit < stream.len());
            let blocks = receiver.iter().collect::<Vec<_>>();
            let kept = &stream[..limit.min(stream.len())];
            assert_eq!(blocks.concat(), kept);
            let blocks = blocks.iter().map(Vec::as_slice);
            assert_eq!(numbered(blocks), expected(kept));
        }
        // The worker may go on after its output is of no use.
        let (sender, _) = mpsc::channel();
        send_blocks(stream.as_slice(), usize::MAX, sender).await?;
        Ok(())
    }
}
