//! Decides when an analysis unit may be prepared (admitted) and when it may run
//! its worker or replay its checkpoint (start).
//!
//! The Store takes results in plan order, so a slow unit holds back every
//! result behind it. The units behind it still run in the meantime, as long as
//! the results that wait for the Store stay small. The executor is busy while
//! the Store takes a result; the units wait here on their own, so the next one
//! starts as soon as a slot is free. Checkpoints are read back one at a time in
//! a slot of their own, so the next one is ready when the Store has taken the
//! one before it.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use tokio::sync::watch;

use crate::cancellation::CancellationToken;

/// Results that wait for the Store may hold this much memory before only the
/// units next to the one that the Store waits for may start.
const MAX_WAITING_RESULT_BYTES: usize = 256 * 1024 * 1024;
/// Units that may be admitted past the one that the Store waits for. Each may
/// hold an open file for its checkpoint.
const MAX_UNITS_AHEAD: usize = 128;

/// Checkpoints that are read back at a time. One keeps ahead of the Store, and
/// its result may be as large as the output of a whole repository.
const REPLAY_CONCURRENCY: usize = 1;

/// What an admitted unit does when it starts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnitWork {
    Worker,
    Replay,
}

/// The units that share a number of slots.
struct UnitLane {
    concurrency: usize,
    /// Admitted units that did not start.
    admitted: BTreeSet<usize>,
    running: BTreeSet<usize>,
}

impl UnitLane {
    fn new(concurrency: usize) -> Self {
        Self {
            concurrency,
            admitted: BTreeSet::new(),
            running: BTreeSet::new(),
        }
    }

    fn remove(&mut self, index: usize) -> bool {
        self.admitted.remove(&index) | self.running.remove(&index)
    }

    fn len(&self) -> usize {
        self.admitted.len() + self.running.len()
    }
}

/// The running, waiting and finished units of one schedule, by schedule index.
struct UnitQueue {
    workers: UnitLane,
    replays: UnitLane,
    /// The size of each result that waits for the Store.
    results: BTreeMap<usize, usize>,
    /// The unit whose result the Store takes next.
    next_ingest: usize,
    /// Whether the Store is taking the result of the unit before that, or rows of
    /// this one while its worker still writes.
    store_is_busy: bool,
}

impl UnitQueue {
    fn results_are_small(&self) -> bool {
        self.results.values().sum::<usize>() < MAX_WAITING_RESULT_BYTES
    }

    /// Whether the unit is next to the one that the Store waits for. Such units
    /// may always go on, so the schedule never stops.
    fn is_next(&self, index: usize, concurrency: usize) -> bool {
        index < self.next_ingest + concurrency
    }

    fn units_ahead(&self) -> usize {
        self.workers.len() + self.replays.len() + self.results.len()
    }

    fn lane(&mut self, work: UnitWork) -> &mut UnitLane {
        match work {
            UnitWork::Worker => &mut self.workers,
            UnitWork::Replay => &mut self.replays,
        }
    }

    /// Starts the unit if it is the first admitted one of its lane and one of
    /// the lane's slots is free.
    fn start(&mut self, index: usize, work: UnitWork) -> bool {
        let concurrency = self.lane(work).concurrency;
        let has_room = self.is_next(index, concurrency) || self.results_are_small();
        let lane = self.lane(work);
        let starts =
            lane.admitted.first() == Some(&index) && lane.running.len() < concurrency && has_room;
        if starts {
            lane.admitted.remove(&index);
            lane.running.insert(index);
        }
        starts
    }
}

/// The slots in which units run their worker, and others in which
/// [`REPLAY_CONCURRENCY`] units replay their checkpoint.
#[derive(Clone)]
pub(crate) struct UnitSlots {
    queue: Arc<watch::Sender<UnitQueue>>,
}

/// An admitted unit's place in the queue. Dropping it gives up the place.
pub(crate) struct UnitSlot {
    slots: UnitSlots,
    index: usize,
    work: UnitWork,
}

impl UnitSlots {
    /// Slots for at most `concurrency` workers at a time.
    pub(crate) fn new(concurrency: usize) -> Self {
        Self {
            queue: Arc::new(watch::Sender::new(UnitQueue {
                workers: UnitLane::new(concurrency),
                replays: UnitLane::new(REPLAY_CONCURRENCY),
                results: BTreeMap::new(),
                next_ingest: 0,
                store_is_busy: false,
            })),
        }
    }

    /// Whether the unit may be prepared before the Store has taken the results
    /// of the units before it.
    pub(crate) fn may_admit(&self, index: usize) -> bool {
        let queue = self.queue.borrow();
        let store_cannot_go_on =
            queue.store_is_busy || !queue.results.contains_key(&queue.next_ingest);
        queue.is_next(index, queue.workers.concurrency)
            || (store_cannot_go_on
                && queue.results_are_small()
                && queue.units_ahead() < MAX_UNITS_AHEAD)
    }

    /// A place for a unit that runs its worker.
    pub(crate) fn admit(&self, index: usize) -> UnitSlot {
        self.admit_to(index, UnitWork::Worker)
    }

    /// A place for a unit that replays its checkpoint.
    pub(crate) fn admit_replay(&self, index: usize) -> UnitSlot {
        self.admit_to(index, UnitWork::Replay)
    }

    fn admit_to(&self, index: usize, work: UnitWork) -> UnitSlot {
        self.queue.send_if_modified(|queue| {
            queue.lane(work).admitted.insert(index);
            // This lets no other unit start, so none has to wake up.
            false
        });
        UnitSlot {
            slots: self.clone(),
            index,
            work,
        }
    }

    /// Notes that the Store takes the result of `index` now, or that the unit
    /// has none because it never started.
    pub(crate) fn pass(&self, index: usize) {
        self.queue.send_modify(|queue| {
            queue.results.remove(&index);
            queue.next_ingest = index + 1;
            queue.store_is_busy = true;
        });
    }

    /// The unit whose result the Store takes next. It may still be busy with the
    /// one before.
    pub(crate) fn next_ingest(&self) -> usize {
        self.queue.borrow().next_ingest
    }

    /// Notes that the Store takes the next result while its worker writes it.
    pub(crate) fn keep_store_busy(&self) {
        self.queue.send_if_modified(|queue| {
            queue.store_is_busy = true;
            // The executor asks again whenever it goes on.
            false
        });
    }

    /// Notes that the Store has taken what it was given.
    pub(crate) fn store_is_free(&self) {
        self.queue.send_if_modified(|queue| {
            queue.store_is_busy = false;
            // This lets no unit start, so none has to wake up.
            false
        });
    }
}

impl UnitSlot {
    /// Waits until the unit may run. `false` when the scan is cancelled first.
    pub(crate) async fn start(&self, cancellation: &CancellationToken) -> bool {
        let queue = &self.slots.queue;
        let mut changes = queue.subscribe();
        loop {
            if cancellation.is_cancelled() {
                return false;
            }
            if queue.send_if_modified(|queue| queue.start(self.index, self.work)) {
                return true;
            }
            tokio::select! {
                changed = changes.changed() => changed.expect("the slot keeps the queue alive"),
                () = cancellation.cancelled() => return false,
            }
        }
    }

    /// The slots of the lane that no unit uses.
    pub(crate) fn free_slots(&self) -> usize {
        let queue = self.slots.queue.borrow();
        let lane = match self.work {
            UnitWork::Worker => &queue.workers,
            UnitWork::Replay => &queue.replays,
        };
        lane.concurrency.saturating_sub(lane.running.len())
    }

    /// Gives the slot to the next unit, and notes the result of this one, which
    /// waits for the Store.
    pub(crate) fn finish(self, result_bytes: usize) {
        self.slots.queue.send_modify(|queue| {
            queue.lane(self.work).remove(self.index);
            queue.results.insert(self.index, result_bytes);
        });
    }
}

impl Drop for UnitSlot {
    fn drop(&mut self) {
        self.slots
            .queue
            .send_if_modified(|queue| queue.lane(self.work).remove(self.index));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started(slots: &UnitSlots, index: usize) -> bool {
        slots
            .queue
            .send_if_modified(|queue| queue.start(index, UnitWork::Worker))
    }

    #[test]
    fn units_run_ahead_of_a_slow_one_in_order_while_their_results_are_small() {
        let slots = UnitSlots::new(2);
        let mut places = (0..6).map(|index| slots.admit(index)).collect::<Vec<_>>();
        // The first units start in order, as many as there are slots.
        assert!(!started(&slots, 1));
        assert!(started(&slots, 0));
        assert!(!started(&slots, 2));
        assert!(started(&slots, 1));
        assert!(!started(&slots, 2));
        // Units run ahead while unit 0 is slow, until the results are too big.
        places.remove(1).finish(10);
        assert!(started(&slots, 2));
        assert!(slots.may_admit(6));
        places.remove(1).finish(MAX_WAITING_RESULT_BYTES);
        assert!(!slots.may_admit(6));
        assert!(!started(&slots, 3));
        // A result that the Store takes no longer counts.
        places.remove(0).finish(MAX_WAITING_RESULT_BYTES);
        slots.pass(0);
        assert!(!started(&slots, 3));
        slots.pass(1);
        assert!(started(&slots, 3));
        assert!(!started(&slots, 4));
        slots.pass(2);
        assert!(started(&slots, 4));
        // A unit that gives up its place frees the slot.
        drop(places.remove(0));
        assert!(started(&slots, 5));
    }

    #[test]
    fn a_result_that_the_store_waits_for_is_taken_before_more_units_are_prepared() {
        let slots = UnitSlots::new(2);
        slots.admit(0).finish(1);
        assert!(slots.may_admit(1));
        assert!(!slots.may_admit(2));
        slots.pass(0);
        assert!(slots.may_admit(7));
        // The next result has to wait as long as the Store takes this one.
        slots.admit(1).finish(1);
        assert!(slots.may_admit(7));
        slots.store_is_free();
        assert!(!slots.may_admit(7));
        slots.pass(1);
        let places = (2..MAX_UNITS_AHEAD + 2)
            .map(|index| slots.admit(index))
            .collect::<Vec<_>>();
        assert!(slots.may_admit(3));
        assert!(!slots.may_admit(MAX_UNITS_AHEAD + 2));
        drop(places);
        assert!(slots.may_admit(MAX_UNITS_AHEAD + 2));
    }

    #[test]
    fn one_checkpoint_is_replayed_beside_the_running_workers() {
        let slots = UnitSlots::new(1);
        let replays = |index| {
            slots
                .queue
                .send_if_modified(|queue| queue.start(index, UnitWork::Replay))
        };
        let (worker, first, second, third) = (
            slots.admit(0),
            slots.admit_replay(1),
            slots.admit_replay(2),
            slots.admit_replay(3),
        );
        assert!(started(&slots, 0));
        assert!(replays(1));
        assert!(!replays(2));
        first.finish(MAX_WAITING_RESULT_BYTES);
        assert!(!replays(2));
        // A replay that found no usable checkpoint gives up its place, and the
        // unit runs its worker.
        worker.finish(1);
        slots.pass(0);
        slots.pass(1);
        assert!(replays(2));
        drop(second);
        let second = slots.admit(2);
        assert!(started(&slots, 2));
        assert!(replays(3));
        drop((second, third));
    }

    #[tokio::test]
    async fn a_waiting_unit_starts_when_a_slot_is_free_and_stops_when_cancelled() {
        let slots = UnitSlots::new(1);
        let (first, second, third) = (slots.admit(0), slots.admit(1), slots.admit(2));
        let cancellation = CancellationToken::new();
        assert!(first.start(&cancellation).await);
        let waiting = tokio::spawn({
            let cancellation = cancellation.clone();
            async move { second.start(&cancellation).await.then_some(second) }
        });
        tokio::task::yield_now().await;
        first.finish(1);
        let second = waiting.await.unwrap().expect("the slot is free");
        let waiting = tokio::spawn({
            let cancellation = cancellation.clone();
            async move { third.start(&cancellation).await }
        });
        tokio::task::yield_now().await;
        cancellation.cancel();
        assert!(!waiting.await.unwrap());
        drop(second);
    }
}
