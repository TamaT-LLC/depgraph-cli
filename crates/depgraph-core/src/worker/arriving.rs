//! Handing on the events of a large stream while the worker still writes it.

use std::sync::{Arc, Weak, mpsc};

use tokio::sync::mpsc::UnboundedSender;

use super::events::AcceptedEvent;
#[cfg(test)]
use super::events::EncodedEvent;

/// How many events have to be accepted before a stream counts as large.
const LARGE_STREAM_EVENTS: usize = if cfg!(test) { 64 } else { 50_000 };
/// How many events are handed on at a time.
const BATCH_EVENTS: usize = if cfg!(test) { 16 } else { 4_096 };

/// Where the large streams of a schedule are announced. A unit that is tried
/// again has another stream.
#[derive(Clone)]
pub(crate) struct LargeStreams {
    /// The schedule index of the unit whose stream this is.
    pub(crate) index: usize,
    pub(crate) announce: UnboundedSender<(usize, ArrivingEvents)>,
}

/// The accepted events of one stream, in batches and in stream order. They end
/// with the stream, or with the first event that is refused: whether the stream
/// is good shows only in the output of the worker.
pub(crate) struct ArrivingEvents {
    pub(crate) batches: mpsc::Receiver<Vec<AcceptedEvent>>,
    /// Gone once no more events come.
    pub(crate) stream: Weak<()>,
}

#[cfg(test)]
impl ArrivingEvents {
    /// Events that arrived already, `batch` of them at a time.
    pub(crate) fn of(events: &[EncodedEvent], batch: usize) -> Self {
        let (batches, arriving) = mpsc::channel();
        for events in events.chunks(batch) {
            let events = events.iter().cloned();
            let _ = batches.send(events.map(AcceptedEvent::from).collect());
        }
        Self {
            batches: arriving,
            stream: Weak::new(),
        }
    }
}

/// Collects accepted events into batches once there are many.
pub(super) struct Handover {
    streams: LargeStreams,
    waiting: Vec<AcceptedEvent>,
    /// `None` until the stream is large.
    batches: Option<mpsc::Sender<Vec<AcceptedEvent>>>,
    stream: Arc<()>,
}

impl Handover {
    pub(super) fn new(streams: LargeStreams) -> Self {
        Self {
            streams,
            waiting: Vec::new(),
            batches: None,
            stream: Arc::new(()),
        }
    }

    pub(super) fn push(&mut self, event: AcceptedEvent) {
        self.waiting.push(event);
        let enough = match self.batches {
            Some(_) => BATCH_EVENTS,
            None => LARGE_STREAM_EVENTS,
        };
        if self.waiting.len() < enough {
            return;
        }
        if self.batches.is_none() {
            let (batches, arriving) = mpsc::channel();
            let arriving = ArrivingEvents {
                batches: arriving,
                stream: Arc::downgrade(&self.stream),
            };
            let announced = (self.streams.index, arriving);
            // The schedule may have ended.
            let _ = self.streams.announce.send(announced);
            self.batches = Some(batches);
        }
        self.send_waiting();
    }

    fn send_waiting(&mut self) {
        if let Some(batches) = &self.batches {
            for batch in self.waiting.chunks(BATCH_EVENTS) {
                // Nobody may want the events ahead.
                let _ = batches.send(batch.to_vec());
            }
            self.waiting.clear();
        }
    }

    /// Hands on the last events of a stream that ended well.
    pub(super) fn finish(mut self) {
        self.send_waiting();
    }
}
