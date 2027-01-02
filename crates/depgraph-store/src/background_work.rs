//! Work on the database file in another thread, which stops when nobody waits
//! for its outcome any more.

use std::{
    panic::resume_unwind,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

use anyhow::{Context, Result};
use rusqlite::Connection;

use super::{parallel_scan::stop_statements_when, read_cache::open_same_file};

/// Dropping it stops the work.
pub(crate) struct BackgroundWork<T> {
    must_stop: Arc<AtomicBool>,
    working: Option<JoinHandle<Result<T>>>,
}

impl<T: Send + 'static> BackgroundWork<T> {
    /// Has `work` use another connection to the file of `connection`, which
    /// `open` opens before this returns. `None` when there can be none.
    pub(crate) fn start(
        name: &str,
        connection: &Connection,
        open: impl FnOnce(&str) -> Result<Connection>,
        work: impl FnOnce(Connection) -> Result<T> + Send + 'static,
    ) -> Option<Self> {
        let own = open_same_file(connection, open)?;
        let must_stop = Arc::new(AtomicBool::new(false));
        stop_statements_when(&own, &must_stop);
        let working = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || work(own))
            .ok()?;
        Some(Self {
            must_stop,
            working: Some(working),
        })
    }

    /// Whether [`Self::finish`] would not have to wait.
    pub(crate) fn is_finished(&self) -> bool {
        self.working.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Waits for the outcome.
    pub(crate) fn finish(&mut self) -> Result<T> {
        let working = self.working.take().context("the work ends only once")?;
        working.join().unwrap_or_else(|panic| resume_unwind(panic))
    }
}

impl<T> BackgroundWork<T> {
    pub(crate) fn stop(&mut self) {
        // The connection may outlive its work.
        if let Some(working) = self.working.take() {
            self.must_stop.store(true, Ordering::Relaxed);
            let _ = working.join();
        }
    }
}

impl<T> Drop for BackgroundWork<T> {
    fn drop(&mut self) {
        self.stop();
    }
}
