//! Storing a large result while its worker still writes it.
//!
//! The rows of its graph events stay in an open transaction of the Store until
//! the whole result has been checked. Then the ordinary ingestion goes on as if
//! it had just stored them. A result that fails, or that is not what arrived,
//! is ingested from the start instead.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        mpsc::{self, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use depgraph_protocol::JsonTape;
use depgraph_store::Store;
use tokio::sync::Notify;

use crate::{
    analysis_canonical::SourceBatchAliases,
    scan::{GraphEvent, finish_graph_event, in_worker_order},
    worker::{AcceptedEvent, ArrivingEvents, EncodedEvent, WorkerOutput},
};

/// How many finished batches may wait for the Store.
const WAITING_BATCHES: usize = 8;
/// How long the Store takes batches before the scan looks around, for example
/// for a cancellation.
const TURN: Duration = Duration::from_millis(200);

/// The results of a scan that are stored ahead, one at a time.
#[derive(Default)]
pub(crate) struct ResultsAhead(Mutex<LastAhead>);

#[derive(Default)]
struct LastAhead {
    /// What waits for the end of its result.
    events: Option<EventsAhead>,
    /// How many graph events the last of these results had, and its unit. The
    /// stages of one unit return about as many.
    event_count: usize,
    unit_id: Option<String>,
}

/// What the profiles of a stream say about all of its events.
struct StreamProfiles {
    aliases: Option<SourceBatchAliases>,
    unit_id: Option<String>,
    /// The first event, which tells the stream from any other.
    first: EncodedEvent,
}

/// The finished graph events of a result whose rows the Store holds already.
pub(crate) struct EventsAhead {
    profiles: Arc<StreamProfiles>,
    events: Vec<GraphEvent>,
}

/// Graph events that another thread finishes as they arrive.
pub(crate) struct FinishedEvents {
    batches: mpsc::Receiver<FinishedBatch>,
    /// Told when there is another batch, and after the last one.
    news: Arc<Notify>,
    /// Gone once the worker has written its whole stream.
    stream: Weak<()>,
}

struct FinishedBatch {
    profiles: Arc<StreamProfiles>,
    events: Vec<GraphEvent>,
    /// The finished text of each event.
    texts: Vec<Arc<str>>,
}

/// Hands batches on and tells of each, and of the end however it comes.
struct BatchSender {
    batches: Option<mpsc::SyncSender<FinishedBatch>>,
    news: Arc<Notify>,
}

impl BatchSender {
    /// Whether more batches are wanted.
    fn send(&self, batch: FinishedBatch) -> bool {
        let is_wanted = (self.batches.as_ref()).is_some_and(|batches| batches.send(batch).is_ok());
        self.news.notify_one();
        is_wanted
    }
}

impl Drop for BatchSender {
    fn drop(&mut self) {
        self.batches = None;
        self.news.notify_one();
    }
}

impl FinishedEvents {
    /// Finishes `arriving` on another thread. One keeps up with the Store.
    pub(crate) fn of(arriving: ArrivingEvents) -> Self {
        let (sender, batches) = mpsc::sync_channel(WAITING_BATCHES);
        let news = Arc::new(Notify::new());
        let finished = Self {
            batches,
            news: Arc::clone(&news),
            stream: arriving.stream,
        };
        let sender = BatchSender {
            batches: Some(sender),
            news,
        };
        // Without a thread no batch comes, and the result is not stored ahead.
        let _ = thread::Builder::new().spawn(move || {
            if let Err(error) = finish_batches(&arriving.batches, |batch| sender.send(batch)) {
                tracing::debug!(%error, "a result is not stored ahead");
            }
        });
        finished
    }

    /// Waits for something to do for [`ResultsAhead::ingest`].
    pub(crate) async fn news(&mut self) {
        self.news.notified().await;
    }
}

impl ResultsAhead {
    /// Stores the batches of the next result that are finished, for some time.
    /// Once the worker has written its whole stream, it also waits for them.
    /// Returns whether more may come.
    pub(crate) fn ingest(
        &self,
        store: &mut Store,
        scan_id: &str,
        finished: &FinishedEvents,
    ) -> bool {
        let mut last = self.last();
        let started = Instant::now();
        loop {
            let is_written = finished.stream.strong_count() == 0;
            let batch = if is_written {
                (finished.batches.recv()).map_err(|_| TryRecvError::Disconnected)
            } else {
                finished.batches.try_recv()
            };
            let batch = match batch {
                Ok(batch) => batch,
                Err(ended) => return ended == TryRecvError::Empty,
            };
            if let Err(error) = last.ingest(store, scan_id, batch) {
                // The ordinary ingestion tells what is wrong.
                tracing::debug!(%error, "a result could not be stored ahead");
                last.events = None;
                return false;
            }
            if started.elapsed() > TURN {
                finished.news.notify_one();
                return true;
            }
        }
    }

    /// What was stored ahead if it belongs to `output`. Otherwise the Store takes
    /// it back.
    pub(crate) fn take_of(
        &self,
        store: &mut Store,
        output: &WorkerOutput,
    ) -> Result<Option<EventsAhead>> {
        let ahead = (self.last().events.take()).filter(|ahead| ahead.belong_to(output));
        if ahead.is_none() {
            store.discard_rows_ahead()?;
        }
        Ok(ahead)
    }

    /// How many events of the next result are stored.
    #[cfg(test)]
    pub(crate) fn stored_events(&self) -> usize {
        (self.last().events.as_ref()).map_or(0, |ahead| ahead.events.len())
    }

    fn last(&self) -> MutexGuard<'_, LastAhead> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl LastAhead {
    fn ingest(&mut self, store: &mut Store, scan_id: &str, batch: FinishedBatch) -> Result<()> {
        let FinishedBatch {
            profiles,
            events,
            texts,
        } = batch;
        let ahead = match &mut self.events {
            Some(ahead) if Arc::ptr_eq(&ahead.profiles, &profiles) => ahead,
            other => {
                if other.take().is_some() {
                    // The worker failed, and another one tries its unit again.
                    store.discard_rows_ahead()?;
                }
                if self.unit_id != profiles.unit_id {
                    self.event_count = 0;
                    self.unit_id.clone_from(&profiles.unit_id);
                }
                store.start_rows_ahead(scan_id, self.event_count)?;
                other.insert(EventsAhead {
                    profiles,
                    events: Vec::new(),
                })
            }
        };
        store.ingest_rows_ahead(&texts)?;
        ahead.events.extend(events);
        self.event_count = ahead.events.len();
        Ok(())
    }
}

impl EventsAhead {
    /// The events in the order of the worker, without their text.
    pub(crate) fn into_events(self) -> Vec<GraphEvent> {
        in_worker_order(self.events)
    }

    /// Whether the ordinary ingestion of `output` stores the same rows. In one
    /// stream the events are the same if there are as many.
    fn belong_to(&self, output: &WorkerOutput) -> bool {
        let graph_events =
            (output.events.as_encoded().iter()).filter(|event| event.kind().is_some());
        let profiles = output.events.named("profile_declared").collect::<Vec<_>>();
        let first = output.events.as_encoded().first();
        output.error.is_none()
            && first.is_some_and(|first| first.is_copy_of(&self.profiles.first))
            && graph_events.count() == self.events.len()
            && SourceBatchAliases::collect(&profiles)
                .is_ok_and(|aliases| aliases == self.profiles.aliases)
    }
}

/// Finishes the graph events of `batches` and hands them to `take` in order,
/// until that wants no more.
fn finish_batches(
    batches: &mpsc::Receiver<Vec<AcceptedEvent>>,
    mut take: impl FnMut(FinishedBatch) -> bool,
) -> Result<()> {
    let first = batches.recv().context("no event arrived")?;
    // A worker declares its profiles before the graph.
    let mut buffer = String::new();
    let first_event = first
        .first()
        .context("a batch is empty")?
        .whole(&mut buffer);
    let profiles = (first.iter())
        .take_while(|event| event.kind().is_none())
        .map(|event| event.whole(&mut buffer).value())
        .collect::<Result<Vec<_>>>()?;
    let unit_id = (profiles.iter())
        .find_map(|event| event["profile"]["properties"]["analysis_unit_id"].as_str());
    let profiles = Arc::new(StreamProfiles {
        aliases: SourceBatchAliases::collect(&profiles)?,
        unit_id: unit_id.map(str::to_owned),
        first: first_event,
    });
    // The workers whose nodes are merged with stored ones do not get here.
    let stored_nodes = HashMap::new();
    let mut tape = JsonTape::default();
    for batch in std::iter::once(first).chain(batches) {
        let graph_events = batch.iter().filter(|event| event.kind().is_some());
        let (events, texts) = graph_events
            .map(|event| {
                let mut event = GraphEvent::new(event.whole(&mut buffer));
                let aliases = profiles.aliases.as_ref();
                finish_graph_event(&mut event, aliases, &stored_nodes, &mut tape)?;
                // Only the Store needs the text.
                let text = event.encoded.take_json();
                Ok((event, text))
            })
            .collect::<Result<(Vec<_>, Vec<_>)>>()?;
        let finished = FinishedBatch {
            profiles: Arc::clone(&profiles),
            events,
            texts,
        };
        if !take(finished) {
            break;
        }
    }
    Ok(())
}
