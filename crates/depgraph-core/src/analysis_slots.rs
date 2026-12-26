//! Decides when an analysis unit may be prepared (admitted) and when it may run
//! its worker (start).
//!
//! The Store takes results in plan order, so a slow unit holds back every
//! result behind it. The units behind it still run in the meantime, as long as
//! the results that wait for the Store stay small. The executor is busy while
//! the Store takes a result; the units wait here on their own, so the next one
//! starts as soon as a slot is free.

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

/// The running, waiting and finished units of one schedule, by schedule index.
#[derive(Default)]
struct UnitQueue {
    /// Admitted units that did not start.
    admitted: BTreeSet<usize>,
    running: BTreeSet<usize>,
    /// The size of each result that waits for the Store.
    results: BTreeMap<usize, usize>,
    /// The unit whose result the Store takes next.
    next_ingest: usize,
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
        self.admitted.len() + self.running.len() + self.results.len()
    }

    /// Starts the unit if it is the first admitted one and a slot is free.
    fn start(&mut self, index: usize, concurrency: usize) -> bool {
        let starts = self.admitted.first() == Some(&index)
            && self.running.len() < concurrency
            && (self.is_next(index, concurrency) || self.results_are_small());
        if starts {
            self.admitted.remove(&index);
            self.running.insert(index);
        }
        starts
    }
}

/// The slots in which at most `concurrency` units run at a time.
#[derive(Clone)]
pub(crate) struct UnitSlots {
    queue: Arc<watch::Sender<UnitQueue>>,
    concurrency: usize,
}

/// An admitted unit's place in the queue. Dropping it gives up the place.
pub(crate) struct UnitSlot {
    slots: UnitSlots,
    index: usize,
}

impl UnitSlots {
    pub(crate) fn new(concurrency: usize) -> Self {
        Self {
            queue: Arc::new(watch::Sender::new(UnitQueue::default())),
            concurrency,
        }
    }

    /// Whether the unit may be prepared before the Store has taken the results
    /// of the units before it.
    pub(crate) fn may_admit(&self, index: usize) -> bool {
        let queue = self.queue.borrow();
        let store_waits = !queue.results.contains_key(&queue.next_ingest);
        queue.is_next(index, self.concurrency)
            || (store_waits && queue.results_are_small() && queue.units_ahead() < MAX_UNITS_AHEAD)
    }

    pub(crate) fn admit(&self, index: usize) -> UnitSlot {
        self.queue.send_if_modified(|queue| {
            queue.admitted.insert(index);
            // This lets no other unit start, so none has to wake up.
            false
        });
        UnitSlot {
            slots: self.clone(),
            index,
        }
    }

    /// Notes a result that waits for the Store.
    pub(crate) fn hold_result(&self, index: usize, bytes: usize) {
        self.queue.send_modify(|queue| {
            queue.running.remove(&index);
            queue.results.insert(index, bytes);
        });
    }

    /// Notes that the Store takes the result of `index` now, or that the unit
    /// has none because it never started.
    pub(crate) fn pass(&self, index: usize) {
        self.queue.send_modify(|queue| {
            queue.results.remove(&index);
            queue.next_ingest = index + 1;
        });
    }
}

impl UnitSlot {
    /// Waits until the unit may run. `false` when the scan is cancelled first.
    pub(crate) async fn start(&self, cancellation: &CancellationToken) -> bool {
        let UnitSlots { queue, concurrency } = &self.slots;
        let mut changes = queue.subscribe();
        loop {
            if cancellation.is_cancelled() {
                return false;
            }
            if queue.send_if_modified(|queue| queue.start(self.index, *concurrency)) {
                return true;
            }
            tokio::select! {
                changed = changes.changed() => changed.expect("the slot keeps the queue alive"),
                () = cancellation.cancelled() => return false,
            }
        }
    }

    /// Gives the slot to the next unit, and notes the result of this one.
    pub(crate) fn finish(self, result_bytes: usize) {
        self.slots.hold_result(self.index, result_bytes);
    }
}

impl Drop for UnitSlot {
    fn drop(&mut self) {
        self.slots.queue.send_if_modified(|queue| {
            queue.admitted.remove(&self.index) | queue.running.remove(&self.index)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started(slots: &UnitSlots, index: usize) -> bool {
        let start = |queue: &mut UnitQueue| queue.start(index, slots.concurrency);
        slots.queue.send_if_modified(start)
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
        slots.hold_result(0, 1);
        assert!(slots.may_admit(1));
        assert!(!slots.may_admit(2));
        slots.pass(0);
        assert!(slots.may_admit(7));
        let places = (1..=MAX_UNITS_AHEAD)
            .map(|index| slots.admit(index))
            .collect::<Vec<_>>();
        assert!(slots.may_admit(2));
        assert!(!slots.may_admit(MAX_UNITS_AHEAD + 1));
        drop(places);
        assert!(slots.may_admit(MAX_UNITS_AHEAD + 1));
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
