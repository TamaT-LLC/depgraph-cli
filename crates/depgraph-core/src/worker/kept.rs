//! Workers that run more than one unit.
//!
//! The Web units of a scan mostly read the same files. A worker that stays
//! after its unit still knows them, so the next unit only pays for its own.
//! Core asks for this in the environment: a worker that does not know the
//! request runs its unit and exits, like a worker for a single unit.

use std::{
    ffi::OsString,
    fmt, io,
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context as TaskContext, Poll, ready},
};

use anyhow::{Context, Result};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncRead, AsyncWriteExt, ReadBuf},
    process::{Child, ChildStderr, ChildStdin, ChildStdout},
    sync::oneshot,
};

use super::{NeutralWorkingDirectory, ProcessTreeGuard, ScanConfig, WorkerSpec};

pub(super) const UNIT_REQUESTS_ENV: &str = "DEPGRAPH_ANALYSIS_UNIT_REQUESTS";
pub(super) const UNIT_REQUESTS_ON_STDIN: &str = "stdin";
/// Ends the output of a unit on stdout and on stderr when the worker waits for
/// the next one. No other line of the protocol looks like it.
const UNIT_FINISHED_LINE: &[u8] = b"{\"analysis_unit_finished\":true}\n";

/// A worker process and its request stream, which it only has when it may run
/// more than one unit.
pub(super) struct WorkerProcess {
    pub child: Child,
    pub guard: ProcessTreeGuard,
    pub requests: Option<ChildStdin>,
    /// What asks a waiting worker for its next unit, until it is sent.
    pub next_request: Vec<u8>,
    pub stdout: ChildStdout,
    pub stderr: ChildStderr,
    /// Kept for as long as the process runs in it.
    pub _working_directory: NeutralWorkingDirectory,
    /// Files that were made for the process and that it may still read.
    pub _request_files: Vec<NamedTempFile>,
}

/// A worker that finished a unit and waits for the next. Its process tree ends
/// with it.
pub(crate) struct KeptWorker {
    program: OsString,
    leading_args: Vec<OsString>,
    process: Option<WorkerProcess>,
}

/// Sends what [`KeptWorker::for_unit`] prepared. That is nothing for a new
/// worker, which knows its unit.
pub(super) async fn send_request(stdin: Option<&mut ChildStdin>, request: &[u8]) -> io::Result<()> {
    if let Some(stdin) = stdin {
        stdin.write_all(request).await?;
        stdin.flush().await?;
    }
    Ok(())
}

impl KeptWorker {
    pub(super) fn new<A>(spec: &WorkerSpec<A>, process: WorkerProcess) -> Self {
        Self {
            program: spec.program.clone(),
            leading_args: spec.leading_args.clone(),
            process: Some(process),
        }
    }

    fn runs(&self, spec: &WorkerSpec) -> bool {
        self.program == spec.program && self.leading_args == spec.leading_args
    }

    fn holds_less_than(&self, bytes: u64) -> bool {
        let memory = |process: &WorkerProcess| process.guard.memory_usage_bytes().ok();
        (self.process.as_ref().and_then(memory)).is_some_and(|held| held < bytes)
    }

    /// Its process with the request for the next unit. The request is not sent
    /// yet: a worker that does not read would block that, so it counts as a part
    /// of the unit.
    pub(super) fn for_unit(
        mut self,
        unit: Option<&Path>,
        inventory: &Path,
    ) -> Result<WorkerProcess> {
        let unit = unit.context("the worker only runs units that have a request")?;
        let mut request = serde_json::to_vec(&serde_json::json!({
            "analysis_unit": unit.to_str().context("the unit request path is not UTF-8")?,
            "inventory_file": inventory.to_str().context("the inventory path is not UTF-8")?,
        }))?;
        request.push(b'\n');
        let mut process = self.process.take().context("the worker has ended")?;
        process.next_request = request;
        process.guard.forget_peak_memory();
        Ok(process)
    }
}

impl fmt::Debug for KeptWorker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        (formatter.debug_struct("KeptWorker"))
            .field("program", &self.program)
            .finish_non_exhaustive()
    }
}

impl Drop for KeptWorker {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            process.guard.terminate();
        }
    }
}

/// The workers of one scan that wait for a unit, each with the stage of its
/// units. A worker never goes on to another stage: the configured worker may be
/// a script that reads the request on its command line, does something for that
/// stage, and starts the real worker, so it does not see later requests. Each
/// worker takes a slot that no unit uses, so there are never more than slots.
#[derive(Clone)]
pub(crate) struct KeptWorkers {
    waiting: Arc<Mutex<Vec<(String, KeptWorker)>>>,
    /// A worker that holds this much memory runs no other unit.
    max_kept_bytes: u64,
}

impl KeptWorkers {
    pub(crate) fn new(config: &ScanConfig) -> Self {
        Self {
            waiting: Arc::default(),
            max_kept_bytes: config.max_worker_memory_bytes / 4,
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Vec<(String, KeptWorker)>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn keep(&self, stage: &str, worker: KeptWorker) {
        self.waiting().push((stage.to_owned(), worker));
    }

    /// For a unit that starts, the worker that finished last if it can run the
    /// unit. The workers beyond the slots that are still free end.
    pub(crate) fn take(
        &self,
        spec: &WorkerSpec,
        stage: Option<&str>,
        free_slots: usize,
    ) -> Option<KeptWorker> {
        let mut waiting = self.waiting();
        let worker = (waiting.iter())
            .rposition(|(kept_stage, worker)| stage == Some(kept_stage) && worker.runs(spec))
            .map(|position| waiting.remove(position).1);
        // The files that the last ones know are more likely those of the next unit.
        let excess = waiting.len().saturating_sub(free_slots);
        waiting.drain(..excess);
        drop(waiting);
        worker.filter(|worker| worker.holds_less_than(self.max_kept_bytes))
    }

    /// Ends the workers that no unit is left for. The ones that wait the longest
    /// end first.
    pub(crate) fn end_idle(&self, more_units_than: impl Fn(&str, usize) -> bool) {
        let mut waiting = self.waiting();
        for position in (0..waiting.len()).rev() {
            let stage = waiting[position].0.as_str();
            let newer = &waiting[position + 1..];
            let newer = newer.iter().filter(|(other, _)| other == stage).count();
            if !more_units_than(stage, newer) {
                waiting.remove(position);
            }
        }
    }
}

/// The output of one unit. It ends with the stream, or with the line that
/// finishes the unit, which is not part of it; then the stream goes back to
/// the worker.
pub(super) struct UnitOutput<R> {
    /// Where the stream goes back to, unless the worker runs a single unit.
    stream: Option<(R, Option<oneshot::Sender<R>>)>,
    /// What was read and not passed on.
    read: Vec<u8>,
}

impl<R> UnitOutput<R> {
    pub(super) fn new(stream: R, more_units: bool) -> (Self, oneshot::Receiver<R>) {
        let (give_back, given_back) = oneshot::channel();
        let output = Self {
            stream: Some((stream, more_units.then_some(give_back))),
            read: Vec::new(),
        };
        (output, given_back)
    }

    fn note(&mut self, read: &[u8]) {
        const LAST: usize = UNIT_FINISHED_LINE.len() - 1;
        if read.is_empty() {
            self.stream = None;
            return;
        }
        self.read.extend_from_slice(read);
        // The compiler process also writes to stderr, so the line may stand
        // anywhere in it. An event cannot contain the line: its strings escape
        // the quotes, and no object in it is followed by a line break.
        let line = (self.read.windows(UNIT_FINISHED_LINE.len()))
            .position(|bytes| bytes[LAST] == b'\n' && bytes == UNIT_FINISHED_LINE);
        if let Some(start) = line {
            self.read.drain(start..=start + LAST);
            if let Some((stream, Some(give_back))) = self.stream.take() {
                // Nobody waits for it when the unit was stopped.
                let _ = give_back.send(stream);
            }
        }
    }

    /// How much of `read` cannot be the start of the finishing line.
    fn complete_bytes(&self) -> usize {
        if self.stream.is_none() {
            return self.read.len();
        }
        let possible = UNIT_FINISHED_LINE.len().min(self.read.len() + 1);
        let start = (1..possible)
            .rev()
            .find(|length| self.read.ends_with(&UNIT_FINISHED_LINE[..*length]))
            .unwrap_or(0);
        self.read.len() - start
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for UnitOutput<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let complete = self.complete_bytes().min(buffer.remaining());
            if complete > 0 {
                buffer.put_slice(&self.read[..complete]);
                self.read.drain(..complete);
                return Poll::Ready(Ok(()));
            }
            let Some((stream, give_back)) = self.stream.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            if give_back.is_none() {
                return Pin::new(stream).poll_read(context, buffer);
            }
            let mut chunk = [0_u8; 8_192];
            let mut chunk = ReadBuf::new(&mut chunk);
            ready!(Pin::new(stream).poll_read(context, &mut chunk))?;
            self.note(chunk.filled());
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    #[cfg(unix)]
    use {
        super::super::{
            AdapterKind, ProfileConfig, WorkerFailureKind, WorkerUnitInput, execute_worker_unit,
            execute_worker_unit_in, neutral_working_directory, worker_spec_from_path,
        },
        crate::cancellation::CancellationToken,
        std::{process::Stdio, time::Duration},
        tokio::time::timeout,
    };

    #[tokio::test]
    async fn output_ends_with_the_finished_unit_and_the_stream_goes_on() -> Result<()> {
        // A line that arrives in many pieces is still recognized.
        let (mut worker, mut stream) = tokio::io::duplex(7);
        let finished = std::str::from_utf8(UNIT_FINISHED_LINE)?;
        let quoted = serde_json::to_string(finished)?;
        let start = &finished[..finished.len() - 1];
        for events in [
            format!("{quoted}\n"),
            String::new(),
            format!("{start} {start}"),
        ] {
            let (mut output, given_back) = UnitOutput::new(stream, true);
            let written = format!("{events}{finished}");
            let mut read = Vec::new();
            let (write, end) = tokio::join!(
                worker.write_all(written.as_bytes()),
                output.read_to_end(&mut read)
            );
            write?;
            end?;
            assert_eq!(String::from_utf8(read)?, events);
            stream = given_back.await?;
        }
        // A worker that ends gives no stream back.
        let (mut output, given_back) = UnitOutput::new(stream, true);
        worker.write_all(b"last\n").await?;
        drop(worker);
        let mut read = Vec::new();
        output.read_to_end(&mut read).await?;
        assert_eq!(read, b"last\n");
        drop(output);
        assert!(given_back.await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn output_around_the_finishing_line_is_kept() -> Result<()> {
        let mut written = b"no line break".to_vec();
        written.extend_from_slice(UNIT_FINISHED_LINE);
        written.extend_from_slice(b", late");
        let (mut output, given_back) = UnitOutput::new(written.as_slice(), true);
        let mut read = Vec::new();
        output.read_to_end(&mut read).await?;
        assert_eq!(read, b"no line break, late");
        assert!(given_back.await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn a_worker_for_a_single_unit_may_print_any_line() -> Result<()> {
        let (mut output, given_back) = UnitOutput::new(UNIT_FINISHED_LINE, false);
        let mut read = Vec::new();
        output.read_to_end(&mut read).await?;
        assert_eq!(read, UNIT_FINISHED_LINE);
        drop(output);
        assert!(given_back.await.is_err());
        Ok(())
    }

    #[cfg(unix)]
    fn web_worker(path: &str) -> WorkerSpec {
        worker_spec_from_path(AdapterKind::Web, path.into(), None)
    }

    /// `command` in the place of a worker that finished a unit.
    #[cfg(unix)]
    fn waiting_worker(spec: &WorkerSpec, command: &[&str]) -> Result<KeptWorker> {
        let mut child = tokio::process::Command::new(command[0])
            .args(&command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let process = WorkerProcess {
            guard: ProcessTreeGuard::attach(&child)?,
            requests: child.stdin.take(),
            next_request: Vec::new(),
            stdout: child.stdout.take().context("stdout")?,
            stderr: child.stderr.take().context("stderr")?,
            _working_directory: neutral_working_directory(Path::new("/tmp"))?,
            _request_files: Vec::new(),
            child,
        };
        Ok(KeptWorker::new(spec, process))
    }

    /// A worker that never reads its requests, when they no longer fit the pipe.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_unit_that_cannot_be_asked_for_ends_like_one_that_runs() -> Result<()> {
        let files = tempfile::tempdir()?;
        let input_with = |seconds: u64| WorkerUnitInput {
            root: files.path().to_owned(),
            scan_id: "blocked".into(),
            config: ScanConfig {
                worker_timeout_seconds: seconds,
                ..ScanConfig::default()
            },
            profiles: ProfileConfig::default(),
            cancellation: CancellationToken::new(),
            inventory: files.path().join("inventory"),
            unit_request: Some(files.path().join("request")),
            more_units: true,
            scan_cache: None,
            runtime_versions: None,
            large_streams: None,
        };
        let spec = web_worker("no such worker");
        let blocked = async || -> Result<(KeptWorker, i32)> {
            let mut worker = waiting_worker(&spec, &["sleep", "600"])?;
            let process = worker.process.as_mut().context("no process")?;
            let requests = process.requests.as_mut().context("no requests")?;
            let fill = async { while requests.write_all(&[b'\n'; 4_096]).await.is_ok() {} };
            assert!(timeout(Duration::from_millis(200), fill).await.is_err());
            let id = process.child.id().context("no process ID")?;
            Ok((worker, i32::try_from(id)?))
        };
        let has_ended = |process: i32| unsafe { libc::kill(process, 0) } != 0;

        let (worker, process) = blocked().await?;
        let run = execute_worker_unit_in(&spec, &input_with(1), Some(worker)).await;
        assert_eq!(run.output.failure_kind, Some(WorkerFailureKind::Timeout));
        assert!(run.kept_worker.is_none());
        assert!(has_ended(process));

        // A cancelled unit does not run again.
        let (worker, process) = blocked().await?;
        let input = input_with(600);
        let cancellation = input.cancellation.clone();
        let ((output, kept_worker), ()) = tokio::join!(
            execute_worker_unit(&spec, input, Some(worker), |_| Ok(())),
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                cancellation.cancel();
            }
        );
        assert_eq!(output.failure_kind, Some(WorkerFailureKind::Cancelled));
        assert!(kept_worker.is_none());
        assert!(has_ended(process));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn waiting_workers_only_take_free_slots() -> Result<()> {
        let waiting = |worker: &str| waiting_worker(&web_worker(worker), &["cat"]);
        let workers = KeptWorkers::new(&ScanConfig::default());
        for _ in 0..3 {
            workers.keep("syntax", waiting("web")?);
        }
        assert!(
            workers
                .take(&web_worker("other"), Some("syntax"), 3)
                .is_none()
        );
        assert!(
            workers
                .take(&web_worker("web"), Some("semantic"), 3)
                .is_none()
        );
        assert!(workers.take(&web_worker("web"), None, 2).is_none());
        assert_eq!(workers.waiting().len(), 2);
        assert!(
            workers
                .take(&web_worker("web"), Some("syntax"), 1)
                .is_some()
        );
        assert_eq!(workers.waiting().len(), 1);
        // The one that waits the longest ends first.
        workers.keep("semantic", waiting("web")?);
        assert!(
            workers
                .take(&web_worker("other"), Some("syntax"), 1)
                .is_none()
        );
        assert_eq!(workers.waiting()[0].0, "semantic");
        // The ones that no unit is left for end.
        for worker in ["web", "last"] {
            workers.keep("syntax", waiting(worker)?);
        }
        workers.end_idle(|stage, workers| stage == "syntax" && workers < 1);
        assert_eq!(workers.waiting().len(), 1);
        assert!(workers.waiting()[0].1.runs(&web_worker("last")));
        workers.end_idle(|_, _| false);
        assert!(workers.waiting().is_empty());
        // A worker that holds too much memory runs no other unit.
        let workers = KeptWorkers {
            max_kept_bytes: 1,
            ..workers
        };
        workers.keep("syntax", waiting("web")?);
        assert!(
            workers
                .take(&web_worker("web"), Some("syntax"), 1)
                .is_none()
        );
        assert!(workers.waiting().is_empty());
        Ok(())
    }
}
