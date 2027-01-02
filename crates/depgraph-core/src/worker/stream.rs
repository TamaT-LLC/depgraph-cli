//! Reading a worker's protocol stream while the worker still writes it.

use std::{
    io, iter,
    sync::{Arc, mpsc},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, watch},
    time::timeout,
};

/// How large the blocks of lines are that threads decode. A longer line has a
/// block of its own.
const BLOCK_BYTES: usize = 64 * 1024;

/// How much of a stream has to arrive before decoding it takes other threads.
pub(super) const MIN_PARALLEL_BYTES: usize = 8 * BLOCK_BYTES;

/// How many blocks may wait for the threads that decode them. A worker that
/// writes faster waits for them too: otherwise most of a large output would be
/// in memory twice.
const WAITING_BLOCKS: usize = if cfg!(test) { 16 } else { 512 };

/// How many blocks a long line counts as at most. Those that arrive before the
/// decoding starts still fit beside it, so neither side waits for the other.
const MAX_BLOCKS_OF_LINE: usize = WAITING_BLOCKS - MIN_PARALLEL_BYTES / BLOCK_BYTES;

/// Whole lines of a stream. It counts as waiting until it is dropped.
pub(super) struct LineBlock {
    bytes: Vec<u8>,
    _waiting: Option<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for LineBlock {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Where blocks wait for their decoding.
#[derive(Clone)]
pub(super) struct WaitingRoom {
    places: Arc<Semaphore>,
    patience: Duration,
    progress: watch::Sender<u64>,
}

impl WaitingRoom {
    /// The worker is held up no longer than `patience` at a time. That starts
    /// its time limit anew, by `progress` both when it is held up and when it
    /// goes on, so `patience` has to be shorter than the limit.
    pub(super) fn new(patience: Duration, progress: watch::Sender<u64>) -> Self {
        Self {
            places: Arc::new(Semaphore::new(WAITING_BLOCKS)),
            patience,
            progress,
        }
    }

    /// Takes any number of blocks from now on.
    pub(super) fn open(&self) {
        self.places.close();
    }

    async fn enter(&self, bytes: Vec<u8>) -> LineBlock {
        let size = (bytes.len() / BLOCK_BYTES).clamp(1, MAX_BLOCKS_OF_LINE);
        let size = u32::try_from(size).unwrap_or(u32::MAX);
        let place = match Arc::clone(&self.places).try_acquire_many_owned(size) {
            Ok(place) => Some(place),
            Err(TryAcquireError::Closed) => None,
            Err(TryAcquireError::NoPermits) => {
                self.progress.send_modify(|_| ());
                let place = Arc::clone(&self.places).acquire_many_owned(size);
                let place = timeout(self.patience, place).await;
                if place.is_err() {
                    self.open();
                }
                self.progress.send_modify(|_| ());
                place.ok().and_then(Result::ok)
            }
        };
        LineBlock {
            bytes,
            _waiting: place,
        }
    }
}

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
    blocks: mpsc::Sender<LineBlock>,
    room: WaitingRoom,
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
            let block = std::mem::replace(&mut waiting, unfinished_line);
            // What nobody receives leaves the room at once.
            let _ = blocks.send(room.enter(block).await);
        }
    }
    // Nothing is left to read, so the worker is not held up any more.
    let _ = blocks.send(LineBlock {
        bytes: waiting,
        _waiting: None,
    });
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

    const LONG: Duration = Duration::from_secs(60);

    fn patient_room() -> WaitingRoom {
        WaitingRoom::new(2 * LONG, watch::channel(0).0)
    }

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
            let received = std::thread::spawn(move || received_bytes(receiver.iter()));
            let sending = send_blocks(stream.as_slice(), limit, sender, patient_room());
            let ((), truncated) = sending.await?;
            assert_eq!(truncated, limit < stream.len());
            let blocks = received.join().expect("the blocks are received");
            let kept = &stream[..limit.min(stream.len())];
            assert_eq!(blocks.concat(), kept);
            let blocks = blocks.iter().map(Vec::as_slice);
            assert_eq!(numbered(blocks), expected(kept));
        }
        Ok(())
    }

    fn received_bytes(blocks: impl Iterator<Item = LineBlock>) -> Vec<Vec<u8>> {
        blocks.map(|block| block.bytes).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_limit_of_a_worker_does_not_pay_for_being_held_up() {
        let stream = stream("\n").repeat(8);
        let (progress, observed) = watch::channel(0);
        let room = WaitingRoom::new(Duration::from_secs(30), progress);
        let (sender, receiver) = mpsc::channel();
        let working = async {
            tokio::time::sleep(Duration::from_secs(290)).await;
            // Nobody decodes until the room is open.
            send_blocks(&stream[..], usize::MAX, sender, room).await?;
            tokio::time::sleep(Duration::from_secs(295)).await;
            io::Result::Ok(())
        };
        let limit = Duration::from_secs(300);
        let started = tokio::time::Instant::now();
        let finished = crate::worker_progress::wait_with_progress(working, limit, observed).await;
        assert!(finished.is_ok_and(|sent| sent.is_ok()));
        assert_eq!(started.elapsed(), Duration::from_secs(615));
        assert_eq!(received_bytes(receiver.iter()).concat(), stream);
    }

    #[tokio::test]
    async fn a_worker_that_writes_faster_waits_for_the_decoding() -> io::Result<()> {
        let stream = stream("\n").repeat(8);
        let send = |room: &WaitingRoom| {
            let (sender, receiver) = mpsc::channel();
            let sending = send_blocks(&stream[..], usize::MAX, sender, room.clone());
            (Box::pin(timeout(LONG, sending)), receiver)
        };
        // Nobody decodes, until the output is of no use or the worker has ended.
        for ends in [true, false] {
            let room = patient_room();
            let (mut sending, receiver) = send(&room);
            let mut waiting = Vec::new();
            for _ in 0..2 {
                let sent = timeout(Duration::from_millis(50), &mut sending).await;
                assert!(sent.is_err());
                waiting.extend(receiver.try_iter());
                assert!((2..=WAITING_BLOCKS).contains(&waiting.len()));
            }
            if ends {
                room.open();
                sending.await??;
                waiting.extend(receiver);
                assert_eq!(received_bytes(waiting.into_iter()).concat(), stream);
            } else {
                drop((receiver, waiting));
                sending.await??;
            }
        }

        // Decoding starts with a few blocks, also when a very long line follows.
        let mut stream = "short\n".repeat(BLOCK_BYTES).into_bytes();
        stream.extend_from_slice(&vec![b'x'; 2 * WAITING_BLOCKS * BLOCK_BYTES]);
        let expected = expected(&stream);
        let (sender, receiver) = mpsc::channel();
        let decoded = std::thread::spawn(move || {
            depgraph_protocol::parallel::map_received_ahead(
                &receiver,
                |block: &LineBlock| block.as_ref().len(),
                MIN_PARALLEL_BYTES,
                || (),
                |(), block: LineBlock| decode_lines(block.as_ref(), <[u8]>::to_vec),
                |blocks| numbered_lines(blocks).collect::<Vec<_>>(),
            )
        });
        let sending = send_blocks(&stream[..], usize::MAX, sender, patient_room());
        timeout(LONG, sending).await??;
        assert!(decoded.join().expect("the blocks are decoded") == expected);
        Ok(())
    }
}
