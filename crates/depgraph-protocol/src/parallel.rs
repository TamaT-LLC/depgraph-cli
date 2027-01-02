//! Splitting work over the available cores without changing its result.
//!
//! Every function returns what running its steps one after another returns,
//! including the error that comes first in input order.

use std::{
    iter,
    num::NonZeroUsize,
    panic::resume_unwind,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

/// Below this many items per thread, starting one costs more than it saves.
pub const MIN_ITEMS_PER_THREAD: usize = 512;
const MAX_THREADS: usize = 8;
/// Items handed to a thread at a time.
pub const CHUNK_ITEMS: usize = 128;
/// Chunks that each queue of a thread holds, which bounds the memory in flight.
pub const WAITING_CHUNKS: usize = 1;

/// Threads worth using for `items` items.
#[must_use]
pub fn thread_count(items: usize) -> usize {
    available_threads().min(items / MIN_ITEMS_PER_THREAD).max(1)
}

/// Threads worth using for any number of items.
#[must_use]
pub fn available_threads() -> usize {
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_THREADS)
}

/// The result of a finished thread, or its panic.
pub fn joined<T>(worker: thread::ScopedJoinHandle<'_, T>) -> T {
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
    if thread_count(items.len()) == 1 {
        let mut state = state();
        return consume(&mut items.iter().map(|item| map(&mut state, item)));
    }
    map_chunks_ahead(
        items,
        state,
        |state, _, chunk| {
            chunk
                .iter()
                .map(|item| map(state, item))
                .collect::<Vec<_>>()
        },
        |chunks| consume(&mut chunks.flatten()),
    )
}

/// Maps chunks of `items` like [`map_ahead`]. `map` receives the position of
/// the first item of the chunk.
pub fn map_chunks_ahead<'a, T: Sync, S, R: Send, O>(
    items: &'a [T],
    state: impl Fn() -> S + Sync,
    map: impl Fn(&mut S, usize, &'a [T]) -> R + Sync,
    consume: impl FnOnce(&mut dyn Iterator<Item = R>) -> O,
) -> O {
    let threads = thread_count(items.len());
    let chunks = || items.chunks(CHUNK_ITEMS).enumerate();
    let map = |state: &mut S, (chunk, items)| map(state, chunk * CHUNK_ITEMS, items);
    if threads == 1 {
        let mut state = state();
        return consume(&mut chunks().map(|chunk| map(&mut state, chunk)));
    }
    let (state, map, chunks) = (&state, &map, &chunks);
    thread::scope(|scope| {
        // Chunks are dealt out in turn, so taking the results in turn restores
        // their order.
        let results = (0..threads)
            .map(|thread| {
                let (sender, receiver) = mpsc::sync_channel(WAITING_CHUNKS);
                scope.spawn(move || {
                    let chunks = chunks().skip(thread).step_by(threads);
                    send_mapped(chunks, state(), map, &sender);
                });
                receiver
            })
            .collect::<Vec<_>>();
        let mut in_turn = results.iter().cycle();
        consume(&mut std::iter::from_fn(|| in_turn.next()?.recv().ok()))
    })
}

/// Sends the mapped `items` until nothing receives them.
fn send_mapped<T, S, R>(
    items: impl IntoIterator<Item = T>,
    mut state: S,
    map: impl Fn(&mut S, T) -> R,
    results: &mpsc::SyncSender<R>,
) {
    for item in items {
        if results.send(map(&mut state, item)).is_err() {
            return;
        }
    }
}

/// Maps the blocks that `blocks` receives like [`map_ahead`], while more of them
/// arrive. It takes other threads only once `size` of the blocks that wait adds
/// up to `min_parallel_size`.
///
/// What `consume` leaves in the iterator is discarded, and mapping stops.
pub fn map_received_ahead<T: Send, S, R: Send, O>(
    blocks: &mpsc::Receiver<T>,
    size: impl Fn(&T) -> usize,
    min_parallel_size: usize,
    state: impl Fn() -> S + Sync,
    map: impl Fn(&mut S, T) -> R + Sync,
    consume: impl FnOnce(&mut dyn Iterator<Item = R>) -> O,
) -> O {
    let threads = available_threads();
    let mut first = Vec::new();
    let mut waiting = 0;
    while threads > 1 && waiting < min_parallel_size {
        let Ok(block) = blocks.recv() else { break };
        waiting += size(&block);
        first.push(block);
    }
    if threads == 1 || waiting < min_parallel_size {
        let mut state = state();
        let blocks = first.into_iter().chain(blocks.iter());
        return consume(&mut blocks.map(|block| map(&mut state, block)));
    }
    let (state, map) = (&state, &map);
    thread::scope(|scope| {
        let mappers = (0..threads)
            .map(|_| {
                let (sender, dealt) = mpsc::channel();
                let (result_sender, results) = mpsc::sync_channel(WAITING_CHUNKS);
                scope.spawn(move || send_mapped(dealt, state(), map, &result_sender));
                (sender, results)
            })
            .collect::<Vec<_>>();
        // Blocks are dealt out in turn, so taking the results in turn restores
        // their order. A mapper only goes away with a panic, which the scope
        // passes on.
        let mut senders = mappers.iter().map(|(sender, _)| sender).cycle();
        let mut results = mappers.iter().map(|(_, results)| results).cycle();
        let mut unfinished = 0_usize;
        let mut deal = |block| senders.next()?.send(block).ok();
        for block in first {
            unfinished += 1;
            deal(block);
        }
        consume(&mut iter::from_fn(|| {
            while let Ok(block) = blocks.try_recv() {
                unfinished += 1;
                deal(block)?;
            }
            if unfinished == 0 {
                let block = blocks.recv().ok()?;
                unfinished += 1;
                deal(block)?;
            }
            unfinished -= 1;
            results.next()?.recv().ok()
        }))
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

/// The stack of the threads of [`map_long`], for recursion as deep as the main
/// thread allows.
const LONG_STACK_BYTES: usize = 16 * 1024 * 1024;
/// Threads of [`map_long`] at most, as each may hold a lot of memory.
const MAX_LONG_THREADS: usize = 4;

/// Maps every item on several threads and collects the results in item order.
/// Unlike [`map_all`], this is for a few items that each take long.
///
/// When the system refuses a thread, those that run map the rest, and without
/// any this thread does.
pub fn map_long<'a, T: Sync, R: Send>(items: &'a [T], map: impl Fn(&'a T) -> R + Sync) -> Vec<R> {
    let threads = available_threads().min(MAX_LONG_THREADS).min(items.len());
    map_on_stacks(items, std::iter::repeat_n(LONG_STACK_BYTES, threads), map)
}

/// Does what [`map_long`] does, on a thread for each of the stack sizes.
fn map_on_stacks<'a, T: Sync, R: Send>(
    items: &'a [T],
    stacks: impl Iterator<Item = usize>,
    map: impl Fn(&'a T) -> R + Sync,
) -> Vec<R> {
    let waiting = Mutex::new(items.iter().enumerate());
    let work = || {
        std::iter::from_fn(|| {
            waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .next()
        })
        .map(|(position, item)| (position, map(item)))
        .collect::<Vec<_>>()
    };
    let mut results = thread::scope(|scope| {
        let workers = stacks
            .map_while(|stack| {
                let thread = thread::Builder::new().stack_size(stack);
                thread.spawn_scoped(scope, work).ok()
            })
            .collect::<Vec<_>>();
        let mut results = workers.into_iter().flat_map(joined).collect::<Vec<_>>();
        // Nothing waits by now, unless no thread started.
        results.extend(work());
        results
    });
    results.sort_unstable_by_key(|(position, _)| *position);
    results.into_iter().map(|(_, result)| result).collect()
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

/// Checks every item, on several threads when there are many, and returns the
/// error of the first item in order that fails. `check` receives the position
/// of the item. Each thread keeps one `state`.
pub fn check_all<'a, T: Sync, S, E: Send>(
    items: &'a [T],
    state: impl Fn() -> S + Sync,
    check: impl Fn(&mut S, usize, &'a T) -> Result<(), E> + Sync,
) -> Result<(), E> {
    let threads = thread_count(items.len());
    let chunks = Mutex::new(items.chunks(CHUNK_ITEMS).enumerate());
    let take_chunk = || chunks.lock().unwrap_or_else(PoisonError::into_inner).next();
    let work = || {
        let mut state = state();
        while let Some((chunk, items)) = take_chunk() {
            for (offset, item) in items.iter().enumerate() {
                let position = chunk * CHUNK_ITEMS + offset;
                if let Err(error) = check(&mut state, position, item) {
                    // The chunks that are left come later, and other threads
                    // finish the ones that they have taken.
                    while take_chunk().is_some() {}
                    return Some((position, error));
                }
            }
        }
        None
    };
    let failures = thread::scope(|scope| {
        let others = (1..threads).map(|_| scope.spawn(work)).collect::<Vec<_>>();
        let first = work();
        others
            .into_iter()
            .map(joined)
            .chain([first])
            .collect::<Vec<_>>()
    });
    let first = failures.into_iter().flatten().min_by_key(|(at, _)| *at);
    first.map_or(Ok(()), |(_, error)| Err(error))
}

/// Maps a few items that take long each on up to `max_threads` threads, and
/// collects the results in item order. The other helpers count on many short
/// items.
pub fn map_few<T: Sync, R: Send>(
    items: &[T],
    max_threads: usize,
    map: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let work = || {
        iter::from_fn(|| {
            let index = next.fetch_add(1, Ordering::Relaxed);
            items.get(index).map(|item| (index, map(item)))
        })
        .collect::<Vec<_>>()
    };
    let threads = available_threads().min(max_threads).min(items.len());
    let mut mapped = thread::scope(|scope| {
        let others = (1..threads).map(|_| scope.spawn(work)).collect::<Vec<_>>();
        let mut mapped = work();
        mapped.extend(others.into_iter().flat_map(joined));
        mapped
    });
    mapped.sort_unstable_by_key(|(index, _)| *index);
    mapped.into_iter().map(|(_, result)| result).collect()
}

/// Runs both, at the same time when they go through many `items`.
pub fn both<A: Send, B>(
    items: usize,
    first: impl FnOnce() -> A + Send,
    second: impl FnOnce() -> B,
) -> (A, B) {
    if thread_count(items) == 1 {
        return (first(), second());
    }
    thread::scope(|scope| {
        let first = scope.spawn(first);
        let second = second();
        (joined(first), second)
    })
}

/// Whether `predicate` holds for any item, on several threads when there are
/// many.
pub fn any<T: Sync>(items: &[T], predicate: impl Fn(&T) -> bool + Sync) -> bool {
    let found = |(): &mut (), _, item| if predicate(item) { Err(()) } else { Ok(()) };
    check_all(items, || (), found).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ITEMS: usize = MIN_ITEMS_PER_THREAD * 3 + 17;

    #[test]
    fn received_blocks_keep_their_order() {
        let mapped = |blocks: usize, taken: usize| {
            let (sender, receiver) = mpsc::channel();
            thread::scope(|scope| {
                scope.spawn(move || {
                    (0..blocks).for_each(|block| sender.send(block).expect("receiver"))
                });
                map_received_ahead(
                    &receiver,
                    |_| 1,
                    8,
                    || 0,
                    |calls, block| {
                        *calls += 1;
                        assert!(*calls <= blocks);
                        block * 2
                    },
                    |results| {
                        let kept = results.take(taken).collect::<Vec<_>>();
                        // The end stays the end.
                        assert_eq!(results.next().is_none(), kept.len() == blocks);
                        kept
                    },
                )
            })
        };
        for (blocks, taken) in [(0, 1), (7, 9), (8, 9), (1_000, 2_000), (1_000, 40)] {
            let expected = (0..blocks.min(taken)).map(|block| block * 2);
            assert_eq!(mapped(blocks, taken), expected.collect::<Vec<_>>());
        }
    }

    #[test]
    fn results_keep_the_input_order() {
        let items = (0..ITEMS).collect::<Vec<_>>();
        let expected = items.iter().map(|item| item * 2).collect::<Vec<_>>();
        assert_eq!(map_all(&items, || (), |(), item| item * 2), expected);
        let mut updated = items.clone();
        update_all(&mut updated, || (), |(), item| *item *= 2);
        assert_eq!(updated, expected);
        assert_eq!(map_long(&items, |item| item * 2), expected);
        assert!(map_long(&[] as &[usize], |item| *item).is_empty());
        let first = map_ahead(&items, || (), |(), item| item * 2, |mapped| mapped.nth(5));
        assert_eq!(first, Some(10));
        let positions = map_chunks_ahead(
            &items,
            || (),
            |(), first, chunk| (first, chunk[0], chunk.len()),
            |chunks| chunks.collect::<Vec<_>>(),
        );
        assert!(positions.iter().all(|(position, item, _)| position == item));
        assert_eq!(
            positions.iter().map(|(_, _, len)| len).sum::<usize>(),
            ITEMS
        );
    }

    #[test]
    fn a_thread_that_does_not_start_leaves_its_items_to_the_others() {
        const TOO_LARGE: usize = usize::MAX / 4;
        let refused = thread::Builder::new().stack_size(TOO_LARGE).spawn(|| ());
        assert!(refused.is_err());
        let items = (0..ITEMS).collect::<Vec<_>>();
        let here = thread::current().id();
        for (stacks, stays_here) in [
            (vec![LONG_STACK_BYTES, TOO_LARGE], false),
            (vec![TOO_LARGE, LONG_STACK_BYTES], true),
        ] {
            let mapped = map_on_stacks(&items, stacks.into_iter(), |item| {
                (*item, thread::current().id() == here)
            });
            let expected = items.iter().map(|item| (*item, stays_here));
            assert_eq!(mapped, expected.collect::<Vec<_>>());
        }
    }

    #[test]
    fn checking_returns_the_first_error_in_item_order() {
        for count in [0, 1, ITEMS] {
            let items = (0..count).collect::<Vec<_>>();
            let checked = AtomicUsize::new(0);
            let check = |failing: &'static [usize]| {
                check_all(
                    &items,
                    || (),
                    |(), position, item| {
                        assert_eq!(position, *item);
                        checked.fetch_add(1, Ordering::Relaxed);
                        if failing.contains(item) {
                            return Err(position);
                        }
                        Ok(())
                    },
                )
            };
            assert_eq!(check(&[]), Ok(()));
            assert!(!any(&items, |item| *item == count));
            assert_eq!(checked.load(Ordering::Relaxed), count);
            if count == ITEMS {
                assert_eq!(check(&[1_500, 700, 1_200]), Err(700));
                assert!(any(&items, |item| *item == count - 1));
            }
        }
    }
}
