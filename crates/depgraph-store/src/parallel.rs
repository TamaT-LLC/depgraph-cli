//! Splitting work over the available cores without changing its result.
//!
//! Every function returns what running its steps one after another returns,
//! including the error that comes first in input order.

use std::{
    num::NonZeroUsize,
    panic::resume_unwind,
    sync::{Mutex, PoisonError, mpsc},
    thread,
};

use anyhow::Result;

/// Below this many items per thread, starting one costs more than it saves.
const MIN_ITEMS_PER_THREAD: usize = 512;
const MAX_THREADS: usize = 8;
/// Items handed to a thread at a time.
pub(crate) const CHUNK_ITEMS: usize = 128;
/// Chunks that each queue of a thread holds, which bounds the memory in flight.
const WAITING_CHUNKS: usize = 1;

/// Threads worth using for `items` items.
fn thread_count(items: usize) -> usize {
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_THREADS)
        .min(items / MIN_ITEMS_PER_THREAD)
        .max(1)
}

/// The result of a finished thread, or its panic.
pub(crate) fn joined<T>(worker: thread::ScopedJoinHandle<'_, T>) -> T {
    worker.join().unwrap_or_else(|panic| resume_unwind(panic))
}

/// Maps `items` on other threads ahead of `consume`, which receives the
/// results on this thread in item order. Each thread keeps one `state`.
///
/// What `consume` leaves in the iterator is discarded, and mapping stops.
pub fn map_ahead<'a, T: Sync, S, R: Send, O>(
    items: &'a [T],
    state: impl Fn() -> S + Sync,
    map: impl Fn(&mut S, &'a T) -> R + Sync,
    consume: impl FnOnce(&mut dyn Iterator<Item = R>) -> O,
) -> O {
    let threads = thread_count(items.len());
    if threads == 1 {
        let mut state = state();
        return consume(&mut items.iter().map(|item| map(&mut state, item)));
    }
    let (state, map) = (&state, &map);
    thread::scope(|scope| {
        // Chunks are dealt out in turn, so taking the results in turn restores
        // their order.
        let results = (0..threads)
            .map(|thread| {
                let (sender, receiver) = mpsc::sync_channel::<Vec<R>>(WAITING_CHUNKS);
                scope.spawn(move || {
                    let mut state = state();
                    for chunk in items.chunks(CHUNK_ITEMS).skip(thread).step_by(threads) {
                        let mapped = chunk.iter().map(|item| map(&mut state, item)).collect();
                        if sender.send(mapped).is_err() {
                            return;
                        }
                    }
                });
                receiver
            })
            .collect::<Vec<_>>();
        let mut in_turn = results.iter().cycle();
        consume(&mut std::iter::from_fn(|| in_turn.next()?.recv().ok()).flatten())
    })
}

/// Maps every item on several threads, like [`map_ahead`], and collects the
/// results in item order.
pub fn map_all<'a, T: Sync, S, R: Send>(
    items: &'a [T],
    state: impl Fn() -> S + Sync,
    map: impl Fn(&mut S, &'a T) -> R + Sync,
) -> Vec<R> {
    map_ahead(items, state, map, |mapped| {
        let mut results = Vec::with_capacity(items.len());
        results.extend(mapped);
        results
    })
}

/// Changes every item in place, on several threads when there are many. Each
/// thread keeps one `state`.
pub fn update_all<T: Send, S>(
    items: &mut [T],
    state: impl Fn() -> S + Sync,
    update: impl Fn(&mut S, &mut T) + Sync,
) {
    let threads = thread_count(items.len());
    let chunks = Mutex::new(items.chunks_mut(CHUNK_ITEMS));
    let work = || {
        let mut state = state();
        loop {
            let chunk = chunks.lock().unwrap_or_else(PoisonError::into_inner).next();
            let Some(chunk) = chunk else { return };
            chunk.iter_mut().for_each(|item| update(&mut state, item));
        }
    };
    thread::scope(|scope| {
        for _ in 1..threads {
            scope.spawn(work);
        }
        work();
    });
}

/// Produces batches on this thread, maps them on others, and consumes the
/// results in production order on one more thread. `items` is an estimate of
/// the number of items in all batches.
pub(crate) fn produce_then_map<B: Send, R: Send, O: Send>(
    items: usize,
    produce: impl FnOnce(&mut dyn FnMut(B) -> Result<()>) -> Result<()>,
    map: impl Fn(B) -> Result<R> + Sync,
    mut output: O,
    mut consume: impl FnMut(&mut O, R) -> Result<()> + Send,
) -> Result<O> {
    let threads = thread_count(items);
    if threads == 1 {
        produce(&mut |batch| consume(&mut output, map(batch)?))?;
        return Ok(output);
    }
    let map = &map;
    thread::scope(|scope| {
        let (batches, results): (Vec<_>, Vec<_>) = (0..threads)
            .map(|_| {
                let (batch_sender, batches) = mpsc::sync_channel::<B>(WAITING_CHUNKS);
                let (sender, results) = mpsc::sync_channel::<Result<R>>(WAITING_CHUNKS);
                scope.spawn(move || {
                    for batch in batches {
                        if sender.send(map(batch)).is_err() {
                            return;
                        }
                    }
                });
                (batch_sender, results)
            })
            .unzip();
        let consumer = scope.spawn(move || {
            for receiver in results.iter().cycle() {
                match receiver.recv() {
                    Ok(result) => consume(&mut output, result?)?,
                    Err(mpsc::RecvError) => break,
                }
            }
            Ok::<_, anyhow::Error>(output)
        });
        let mut turn = 0;
        let produced = produce(&mut |batch| {
            batches[turn % threads]
                .send(batch)
                .map_err(|_| anyhow::anyhow!("an earlier batch failed"))?;
            turn += 1;
            Ok(())
        });
        drop(batches);
        // A failed batch comes before whatever stopped its production.
        let output = joined(consumer)?;
        produced?;
        Ok(output)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{bail, ensure};

    const ITEMS: usize = MIN_ITEMS_PER_THREAD * 3 + 17;

    #[test]
    fn results_keep_the_input_order() -> Result<()> {
        let items = (0..ITEMS).collect::<Vec<_>>();
        let double = |chunk: &[usize]| chunk.iter().map(|item| item * 2).collect::<Vec<_>>();
        let expected = double(&items);
        assert_eq!(map_all(&items, || (), |(), item| item * 2), expected);
        let mut updated = items.clone();
        update_all(&mut updated, || (), |(), item| *item *= 2);
        assert_eq!(updated, expected);
        let first = map_ahead(&items, || (), |(), item| item * 2, |mapped| mapped.nth(5));
        assert_eq!(first, Some(10));

        let produced = produce_then_map(
            ITEMS,
            |emit| items.chunks(100).try_for_each(|chunk| emit(chunk.to_vec())),
            |batch| Ok(double(&batch)),
            Vec::new(),
            |output, part| {
                output.extend(part);
                Ok(())
            },
        )?;
        assert_eq!(produced, expected);
        Ok(())
    }

    #[test]
    fn the_first_error_in_input_order_is_returned() {
        let items = (0..ITEMS).collect::<Vec<_>>();
        let fail_late = |chunk: &[usize]| {
            // The later failure is found first.
            if chunk.contains(&600) {
                thread::sleep(std::time::Duration::from_millis(20));
            }
            for item in chunk {
                ensure!(![600, 1_200].contains(item), "item {item}");
            }
            Ok(())
        };
        let produce = |emit: &mut dyn FnMut(Vec<usize>) -> Result<()>| {
            items
                .chunks(CHUNK_ITEMS)
                .try_for_each(|chunk| emit(chunk.to_vec()))?;
            bail!("production")
        };
        let failed = produce_then_map(
            ITEMS,
            produce,
            |batch| fail_late(&batch),
            (),
            |(), ()| Ok(()),
        );
        assert_eq!(failed.unwrap_err().to_string(), "item 600");
        let failed = produce_then_map(ITEMS, produce, |_| Ok(()), (), |(), ()| Ok(()));
        assert_eq!(failed.unwrap_err().to_string(), "production");
    }
}
