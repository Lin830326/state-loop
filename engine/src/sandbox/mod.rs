//! Executes agent-authored JavaScript transforms in a warm child process of the same binary.
//!
//! Process isolation enforces hard time and memory caps while each job runs in a fresh JS realm.
//! Any abnormal reply discards the worker immediately so late output can never bleed into a later job.

mod wire;
pub mod worker;

use std::ffi::OsString;
use std::io::{self, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{self, Fault};
use crate::json::{self, object, Value};
use crate::ops::Program;
use wire::{Frame, Kind};

/// Versioned flag so an upgraded binary never talks to a worker with a mismatched wire protocol.
pub const WORKER_FLAG: &str = concat!("--sandbox-worker-", env!("CARGO_PKG_VERSION"));

const START_LIMIT: Duration = Duration::from_millis(2_500);
const SETTLE_LIMIT: Duration = Duration::from_millis(1_000);
/// Guards against an unresponsive worker; the 1s JS timeout is enforced inside the worker itself.
const ANSWER_LIMIT: Duration = Duration::from_millis(2_000);

/// Recycle a worker after this many jobs or this much retained memory.
const MAX_JOBS: u32 = 200;
const MAX_LEFTOVER: u64 = 32 * 1024 * 1024;

const EXIT_TIMEOUT: i32 = 61;
const EXIT_MEMORY: i32 = 62;

fn refused(reason: &str, message: impl Into<String>) -> Fault {
    Fault::because(error::SANDBOX, message).detail("reason", reason)
}

/// Holds at most one warm worker (lazily started on first use and recycled in the background).
pub struct Sandbox {
    next: Mutex<Option<Receiver<Worker>>>,
}

impl Sandbox {
    pub fn new() -> Sandbox {
        Sandbox { next: Mutex::new(None) }
    }

    pub fn run(&self, program: &Program, deadline: Instant) -> Result<Value, Fault> {
        let fields = [("code", &program.code), ("state", &program.state.text()), ("params", &program.params.text())];
        let job = object(fields.map(|(name, text)| (name, text.as_str().into()))).text();
        // Retry once with a fresh worker if an external kill terminated the warm worker.
        let mut ending = Ending::Died;
        for _ in 0..2 {
            let mut worker = self.take(deadline)?;
            ending = worker.run(&job, deadline);
            if matches!(ending, Ending::Answered(_)) {
                self.prepare(Some(worker));
                break;
            }
            drop(worker);
            self.prepare(None);
            if !matches!(ending, Ending::Died) {
                break;
            }
        }
        match ending {
            Ending::Answered(answer) => read_answer(answer),
            // Request deadline expired before the program got its full time slice.
            Ending::TimedOut if until(deadline).is_zero() => Err(Fault::internal("request deadline expired before program finished")),
            Ending::TimedOut => Err(refused("timeout", "execution exceeded 1 second")),
            Ending::OutOfMemory => Err(refused("memory", "memory exceeded 64 MB")),
            // e.g. native stack exhaustion; isolated to the worker process.
            Ending::Died => Err(refused("throws", "program crashed the sandbox worker")),
        }
    }

    fn take(&self, deadline: Instant) -> Result<Worker, Fault> {
        let coming = self.next.lock().unwrap_or_else(PoisonError::into_inner).take();
        let mut ready = coming.and_then(|coming| coming.recv_timeout(until(deadline)).ok());
        match ready.take_if(|worker| worker.is_running()) {
            Some(worker) => Ok(worker),
            None => Worker::start(until(deadline)).map_err(Fault::internal),
        }
    }

    fn prepare(&self, used: Option<Worker>) {
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        if next.is_some() {
            return; // Keep only one warm worker under concurrent runs.
        }
        let (send, receive) = mpsc::channel();
        let ready = move || match used.and_then(Worker::settle).map_or_else(|| Worker::start(START_LIMIT), Ok) {
            Ok(worker) => drop(send.send(worker)),
            Err(error) => eprintln!("sandbox worker pre-warm failed; will retry on next use: {error}"),
        };
        if thread::Builder::new().spawn(ready).is_ok() {
            *next = Some(receive);
        }
    }
}

fn until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn read_answer(answer: Frame) -> Result<Value, Fault> {
    let text = String::from_utf8(answer.body).map_err(|_| refused("output", "return value is not valid UTF-8"))?;
    match answer.kind {
        Kind::Returned => json::parse(&text).map_err(|defect| match Fault::from(defect) {
            fault if fault.code == error::LIMIT => fault,
            fault => refused("output", fault.message),
        }),
        Kind::TooLong => Err(Fault::because(error::LIMIT, "program output is too large")),
        Kind::Refused | Kind::Ready => {
            let (reason, message) = text.split_once('\n').unwrap_or((&text, ""));
            Err(refused(reason, message))
        }
    }
}

enum Ending {
    Answered(Frame),
    TimedOut,
    OutOfMemory,
    Died,
}

/// Child sandbox process; always killed and reaped on drop.
struct Worker {
    child: Child,
    /// Separate I/O threads prevent a wedged worker from blocking the engine.
    jobs: Sender<Frame>,
    answers: Receiver<Frame>,
    used: u32,
}

impl Worker {
    fn start(limit: Duration) -> io::Result<Worker> {
        let mut child = command()?.spawn()?;
        let (mut input, output) = (child.stdin.take().expect("piped"), child.stdout.take().expect("piped"));
        let (jobs, to_send) = mpsc::channel::<Frame>();
        let (received, answers) = mpsc::channel();
        // Construct `Worker` early so any subsequent error kills the child on drop.
        let worker = Worker { child, jobs, answers, used: 0 };
        thread::Builder::new().spawn(move || to_send.iter().try_for_each(|job| job.write(&mut input)))?;
        thread::Builder::new().spawn(move || {
            let mut output = BufReader::new(output);
            while let Ok(frame) = Frame::read(&mut output) {
                if received.send(frame).is_err() {
                    break;
                }
            }
        })?;
        match worker.answers.recv_timeout(limit.min(START_LIMIT)) {
            Ok(Frame { kind: Kind::Ready, .. }) => Ok(worker),
            _ => Err(io::Error::other("sandbox worker failed to start")),
        }
    }

    fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn run(&mut self, job: &str, deadline: Instant) -> Ending {
        self.used += 1;
        let number = u64::from(self.used);
        if self.jobs.send(Frame { kind: Kind::Returned, number, body: job.into() }).is_err() {
            return Ending::Died;
        }
        match self.answers.recv_timeout(until(deadline).min(ANSWER_LIMIT)) {
            Ok(answer) if answer.kind != Kind::Ready && answer.number == number => Ending::Answered(answer),
            Err(mpsc::RecvTimeoutError::Timeout) => Ending::TimedOut,
            _ => match self.exit_code() {
                Some(EXIT_TIMEOUT) => Ending::TimedOut,
                Some(EXIT_MEMORY) => Ending::OutOfMemory,
                _ => Ending::Died,
            },
        }
    }

    fn exit_code(&mut self) -> Option<i32> {
        for _ in 0..100 {
            match self.child.try_wait() {
                Ok(None) => thread::sleep(Duration::from_millis(1)),
                Ok(Some(status)) => return status.code(),
                Err(_) => break,
            }
        }
        None
    }

    /// Waits for the worker to tear down the previous realm and signal ready; returns `None` if it should be retired.
    fn settle(self) -> Option<Worker> {
        let ready = self.answers.recv_timeout(SETTLE_LIMIT).ok()?;
        let fits = ready.kind == Kind::Ready && ready.number <= MAX_LEFTOVER && self.used < MAX_JOBS;
        fits.then_some(self)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn command() -> io::Result<Command> {
    let mut command = Command::new(program()?);
    command.arg(WORKER_FLAG).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    // Strip environment down to variables needed for dynamic library loading.
    command.env_clear();
    for name in ["PATH", "SystemRoot", "LD_LIBRARY_PATH"] {
        command.envs(std::env::var_os(name).map(|value| (name, value)));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    Ok(command)
}

/// On Linux `/proc/self/exe` keeps pointing at the running binary even if replaced on disk.
fn program() -> io::Result<OsString> {
    if cfg!(target_os = "linux") { Ok("/proc/self/exe".into()) } else { Ok(std::env::current_exe()?.into()) }
}
