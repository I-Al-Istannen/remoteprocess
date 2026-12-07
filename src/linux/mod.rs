#[cfg(use_libunwind)]
pub mod libunwind;
#[cfg(use_libunwind)]
mod symbolication;

use lazy_static::lazy_static;
use libc::pid_t;
use log::{debug, info, warn};

use nix::{
    sched::{setns, CloneFlags},
    sys::ptrace,
    sys::wait,
};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::fd::AsFd;
use std::time::Duration;

use super::Error;

#[cfg(use_libunwind)]
pub use self::symbolication::*;

#[cfg(use_libunwind)]
pub use self::libunwind::Unwinder;

use read_process_memory::{CopyAddress, ProcessHandle};

pub type Pid = pid_t;
pub type Tid = pid_t;

pub struct Process {
    pub pid: Pid,
}

#[derive(Eq, PartialEq, Hash, Copy, Clone)]
pub struct Thread {
    tid: nix::unistd::Pid,
}

impl Process {
    pub fn new(pid: Pid) -> Result<Self, Error> {
        Ok(Self { pid })
    }

    pub fn exe(&self) -> Result<String, Error> {
        let path = std::fs::read_link(format!("/proc/{}/exe", self.pid))?;
        Ok(path.to_string_lossy().to_string())
    }

    pub fn cwd(&self) -> Result<String, Error> {
        let path = std::fs::read_link(format!("/proc/{}/cwd", self.pid))?;
        Ok(path.to_string_lossy().to_string())
    }

    pub fn cmdline(&self) -> Result<Vec<String>, Error> {
        let mut f = File::open(format!("/proc/{}/cmdline", self.pid))?;
        let mut buffer = Vec::new();
        f.read_to_end(&mut buffer)?;

        let mut ret = Vec::new();
        for arg in buffer.split(|b| *b == 0).filter(|b| !b.is_empty()) {
            ret.push(
                String::from_utf8(arg.to_vec())
                    .map_err(|e| Error::Other(format!("Failed to convert utf8 {}", e)))?,
            )
        }
        Ok(ret)
    }

    pub fn lock(&self) -> Result<Lock, Error> {
        let mut locks = Vec::new();
        let mut locked = std::collections::HashSet::new();
        let mut done = false;
        let mut all_locks_failed = true;

        // we need to lock each individual thread of the process, but
        // while we're doing this new threads could be created. keep
        // on creating new locks for each thread until no new locks are
        // created
        while !done {
            done = true;
            for thread in self.threads()? {
                let threadid = thread.id()?;
                if !locked.contains(&threadid) {
                    match thread.lock() {
                        Ok(lock) => {
                            locks.push(lock);
                            locked.insert(threadid);
                            done = false;
                            all_locks_failed = false;
                        }
                        Err(Error::NixError(nix::errno::Errno::ESRCH)) => {
                            // the thread probably exited before we could get a lock
                            continue;
                        }
                        Err(e @ Error::NixError(nix::errno::Errno::EPERM)) => {
                            if !thread.exists() {
                                // The thread was probably in the "exiting" state, which returns
                                // EPERM to the caller. This thread is dead, we can not ptrace
                                // it and we should just ignore it.
                                // See https://elixir.bootlin.com/linux/v6.15.3/source/kernel/ptrace.c#L458
                                continue;
                            }
                            // We likely really have no permission, propagate the error
                            return Err(e);
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }

        if all_locks_failed {
            return Err(Error::Other("All threads failed to lock".to_string()));
        }

        Ok(Lock { locks })
    }

    pub fn threads(&self) -> Result<Vec<Thread>, Error> {
        let mut ret = Vec::new();
        let path = format!("/proc/{}/task", self.pid);
        let tasks = std::fs::read_dir(path)?;
        for entry in tasks {
            let entry = entry?;
            let filename = entry.file_name();
            let thread = match filename.to_str() {
                Some(thread) => thread,
                None => continue,
            };

            if let Ok(threadid) = thread.parse::<i32>() {
                ret.push(Thread {
                    tid: nix::unistd::Pid::from_raw(threadid),
                });
            }
        }
        Ok(ret)
    }

    pub fn child_processes(&self) -> Result<Vec<(Pid, Pid)>, Error> {
        let processes = get_process_tree()?;
        Ok(crate::filter_child_pids(self.pid, &processes))
    }

    #[cfg(use_libunwind)]
    pub fn unwinder(&self) -> Result<Unwinder, Error> {
        Unwinder::new()
    }

    #[cfg(use_libunwind)]
    pub fn symbolicator(&self) -> Result<Symbolicator, Error> {
        Symbolicator::new(self.pid)
    }
}

impl super::ProcessMemory for Process {
    fn read(&self, addr: usize, buf: &mut [u8]) -> Result<(), Error> {
        let handle: ProcessHandle = self.pid.try_into()?;
        Ok(handle.copy_address(addr, buf)?)
    }
}

impl Thread {
    pub fn new(threadid: i32) -> Result<Self, Error> {
        Ok(Self {
            tid: nix::unistd::Pid::from_raw(threadid),
        })
    }

    pub fn lock(&self) -> Result<ThreadLock, Error> {
        ThreadLock::new(self.tid, is_thread_group_leader(self.tid))
    }

    pub fn id(&self) -> Result<Tid, Error> {
        Ok(self.tid.as_raw())
    }

    /// True if this thread still exists and has not yet exited.
    fn exists(&self) -> bool {
        std::path::Path::new(&format!("/proc/{}/stat", self.tid)).exists()
    }

    pub fn active(&self) -> Result<bool, Error> {
        let mut file = File::open(format!("/proc/{}/stat", self.tid))?;
        let mut buf = [0u8; 512];
        let _ = file.read(&mut buf)?;
        match get_active_status(&buf) {
            Some(stat) => Ok(stat == b'R'),
            None => Err(Error::Other(format!(
                "Failed to parse /proc/{}/stat",
                self.tid
            ))),
        }
    }

    pub fn active_status(&self) -> Result<u8, Error> {
        let mut file = File::open(format!("/proc/{}/stat", self.tid))?;
        let mut buf = [0u8; 512];
        let _ = file.read(&mut buf)?;
        match get_active_status(&buf) {
            Some(stat) => Ok(stat),
            None => Err(Error::Other(format!(
                "Failed to parse /proc/{}/stat",
                self.tid
            ))),
        }
    }

    pub fn thread_name(&self) -> Result<Option<String>, Error> {
        let mut file = File::open(format!("/proc/{}/comm", self.tid))?;
        let mut buf = String::new();
        file.read_to_string(&mut buf)?;
        // remove trailing newline
        if buf.ends_with('\n') {
            buf.pop();
        }

        Ok(Some(buf))
    }

    /// The user and system CPU time the thread used so far
    pub fn cpu_time(&self) -> Result<Option<Duration>, Error> {
        // `/proc/<tid>/stat` has the times of the whole process, even for threads other than the
        // main thread
        let path = format!("/proc/{}/task/{}/stat", self.tid, self.tid);
        let stat = std::fs::read_to_string(&path)?;
        let ticks =
            get_cpu_ticks(&stat).ok_or_else(|| Error::Other(format!("Failed to parse {path}")))?;
        let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks_per_second <= 0 {
            return Err(Error::IOError(std::io::Error::last_os_error()));
        }
        Ok(Some(Duration::from_nanos(
            ticks * 1_000_000_000 / ticks_per_second as u64,
        )))
    }
}

/// Parses the user and system CPU time in clock ticks from a `/proc/<tid>/stat` file
fn get_cpu_ticks(stat: &str) -> Option<u64> {
    // The name in the second field may contain spaces and parentheses, so we split after it. The
    // first field after it is the third one.
    let fields = stat
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .collect::<Vec<_>>();
    let utime = fields.get(14 - 3)?.parse::<u64>().ok()?;
    let stime = fields.get(15 - 3)?.parse::<u64>().ok()?;
    Some(utime + stime)
}

fn get_process_tree() -> Result<HashMap<Pid, Pid>, Error> {
    let mut ret = HashMap::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let filename = entry.file_name();
        let pid = match filename.to_str() {
            Some(pid) => pid,
            None => continue,
        };
        if let Ok(pid) = pid.parse::<Pid>() {
            match get_parent_pid(pid) {
                Ok(ppid) => ret.insert(pid, ppid),
                Err(_) => continue,
            };
        }
    }
    Ok(ret)
}

/// This locks a target process using ptrace, and prevents it from running while this
/// struct is alive
pub struct Lock {
    #[allow(dead_code)]
    locks: Vec<ThreadLock>,
}

pub struct ThreadLock {
    tid: nix::unistd::Pid,
    /// Whether the thread is the main thread of its process
    leader: bool,
}

/// Whether `tid` is the main thread of its process. Dead threads are not.
fn is_thread_group_leader(tid: nix::unistd::Pid) -> bool {
    std::fs::read_to_string(format!("/proc/{tid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Tgid:"))
                .and_then(|tgid| tgid.trim().parse::<i32>().ok())
        })
        == Some(tid.as_raw())
}

/// Reaps a thread that died while we had it seized, as it stays a zombie until we do. Our own
/// child is the exception: its exit status belongs to whoever spawned it, e.g. `Child::wait`,
/// and would be lost if we took it.
fn reap_dead_thread(tid: nix::unistd::Pid, leader: bool) {
    if leader && get_parent_pid(tid.as_raw()).ok() == Some(std::process::id() as Pid) {
        return;
    }
    let _ = wait::waitpid(
        tid,
        Some(wait::WaitPidFlag::WNOHANG | wait::WaitPidFlag::__WALL),
    );
}

impl ThreadLock {
    fn new(tid: nix::unistd::Pid, leader: bool) -> Result<Self, Error> {
        // This attaches to the process w/o pausing it.
        ptrace::seize(
            tid,
            // Without this, it *appears* that the tracee can get stuck in the
            // zombie state and our `waitpid` below will just hang.
            ptrace::Options::PTRACE_O_TRACEEXIT,
        )?;

        // From this point on, every early return MUST run ptrace::detach or
        // the tracee will remain seized until this process exits. Construct
        // the ThreadLock value now so Drop handles cleanup on any `?`
        // propagation below. See Drop for ThreadLock for the detach impl.
        let lock = Self { tid, leader };

        // Pause the process using `interrupt`.  Unlike `attach`, this doesn't
        // use `SIGSTOP` or cause execve to send a `SIGTRAP` and so avoids races
        // with signals from foreign processes. On failure, `lock` is dropped
        // on return and Drop runs detach.
        ptrace::interrupt(tid).map_err(Error::NixError)?;

        // Verify that the thread has stopped. We only look at the status here and do not consume
        // it with `WNOWAIT`: for the main thread of our own child, consuming an exit would take
        // the exit status away from whoever waits for that child.
        loop {
            match wait::waitid(
                wait::Id::Pid(tid),
                wait::WaitPidFlag::WSTOPPED
                    | wait::WaitPidFlag::WEXITED
                    | wait::WaitPidFlag::WNOWAIT
                    | wait::WaitPidFlag::__WALL,
            )? {
                // We only really expect to see a `PTRACE_EVENT_STOP`.
                wait::WaitStatus::PtraceEvent(
                    _,
                    nix::sys::signal::Signal::SIGTRAP | nix::sys::signal::Signal::SIGTSTP,
                    event,
                ) if event == ptrace::Event::PTRACE_EVENT_STOP as i32
                    || event == ptrace::Event::PTRACE_EVENT_EXIT as i32 =>
                {
                    break
                }
                // However, experimentally, it appears we see an exit status when
                // a process is dying.
                wait::WaitStatus::Exited(_, _) | wait::WaitStatus::Signaled(..) => {
                    reap_dead_thread(tid, leader);
                    break;
                }
                // Just re-injecting other signals that aren't ours.
                wait::WaitStatus::Stopped(_, sig) => {
                    info!("reinjecting non-SIGSTOP signal {} to {}", sig, tid);
                    ptrace::cont(tid, sig)?;
                }
                // Report an error on everything else.
                status => {
                    return Err(Error::Other(format!(
                        "unexpected waitpid result {:?} to {}",
                        status, tid
                    )))
                }
            }
        }

        debug!("attached to thread {}", tid);
        Ok(lock)
    }
}

impl Drop for ThreadLock {
    fn drop(&mut self) {
        match ptrace::detach(self.tid, None) {
            Ok(()) => debug!("detached from thread {}", self.tid),
            // The thread was woken by a SIGKILL from an `exit_group` while we held it. It is not
            // in a ptrace-stop at this moment, so we can not detach it, but it is about to stop
            // at PTRACE_EVENT_EXIT (we seized it with PTRACE_O_TRACEEXIT). It stays there until
            // we let it go, which keeps the whole process from being reaped.
            Err(nix::errno::Errno::ESRCH) => release_exiting_thread(self.tid, self.leader),
            Err(e) => warn!("Failed to detach from thread {} : {}", self.tid, e),
        }
    }
}

/// Lets a thread that is exiting while we have it seized finish exiting.
fn release_exiting_thread(tid: nix::unistd::Pid, leader: bool) {
    const TIMEOUT: Duration = Duration::from_millis(500);
    let start = std::time::Instant::now();
    loop {
        // Only look for stops. Asking for exits as well could reap the thread group leader, which
        // is the child of whoever profiles it, and take away its exit status from them.
        match wait::waitid(
            wait::Id::Pid(tid),
            wait::WaitPidFlag::WSTOPPED
                | wait::WaitPidFlag::WNOHANG
                | wait::WaitPidFlag::WNOWAIT
                | wait::WaitPidFlag::__WALL,
        ) {
            Ok(wait::WaitStatus::StillAlive) => {}
            // It reached a ptrace-stop, e.g. PTRACE_EVENT_EXIT. Releasing it now should work.
            Ok(status) => {
                debug!("thread {tid} stopped with {status:?} after a failed detach");
                match ptrace::detach(tid, None) {
                    Ok(()) => info!("detached from exiting thread {tid} on the second try"),
                    Err(e) => {
                        warn!("Failed to detach from exiting thread {tid} on the second try: {e}")
                    }
                }
                return;
            }
            // It is not our tracee anymore
            Err(nix::errno::Errno::ECHILD) => return,
            Err(e) => {
                warn!("Failed to wait for exiting thread {tid}: {e}");
                return;
            }
        }
        // A thread that is dead already will never stop
        let dead = match std::fs::read(format!("/proc/{tid}/stat")) {
            Ok(stat) => matches!(get_active_status(&stat), Some(b'Z' | b'X')),
            Err(_) => true,
        };
        if dead {
            info!("thread {tid} was already gone when detaching");
            reap_dead_thread(tid, leader);
            return;
        }
        if start.elapsed() > TIMEOUT {
            warn!("Thread {tid} did not stop after a failed detach, it might stay stuck");
            return;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

pub struct Namespace {
    ns_file: Option<File>,
}

impl Namespace {
    pub fn new(pid: Pid) -> Result<Self, Error> {
        let target_ns_filename = format!("/proc/{}/ns/mnt", pid);
        let self_mnt = std::fs::read_link("/proc/self/ns/mnt")?;
        let target_mnt = std::fs::read_link(&target_ns_filename)?;
        if self_mnt != target_mnt {
            info!("Process {} appears to be running in a different namespace - setting namespace to match", pid);
            let target = File::open(target_ns_filename)?;
            // need to open this here, gets trickier after changing the namespace
            let self_ns = File::open("/proc/self/ns/mnt")?;
            setns(target.as_fd(), CloneFlags::from_bits_truncate(0))?;
            Ok(Self {
                ns_file: Some(self_ns),
            })
        } else {
            info!("Target process is running in same namespace - not changing");
            Ok(Self { ns_file: None })
        }
    }

    pub fn is_set(self) -> bool {
        self.ns_file.is_some()
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        if let Some(ns_file) = self.ns_file.as_ref() {
            setns(ns_file.as_fd(), CloneFlags::from_bits_truncate(0)).unwrap();
            info!("Restored process namespace");
        }
    }
}

fn get_active_status(stat: &[u8]) -> Option<u8> {
    // find the last ')' character, and return the active status field which
    // comes after it.  The comm field itself can contain `)`, so we have to be
    // greedy, looking for the last `)` in the line.
    lazy_static! {
        static ref RE: regex::bytes::Regex =
            regex::bytes::Regex::new(r"(?-u)^\d+ \(.+\) (\w)").unwrap();
    }
    let caps = RE.captures(stat)?;
    Some(caps.get(1)?.as_bytes()[0])
}

fn get_parent_pid(pid: Pid) -> Result<Pid, Error> {
    let mut file = File::open(format!("/proc/{}/stat", pid))?;
    let mut buf = [0u8; 512];
    let _ = file.read(&mut buf)?;
    get_ppid_status(&buf).ok_or_else(|| Error::Other(format!("Failed to parse /proc/{}/stat", pid)))
}

fn get_ppid_status(stat: &[u8]) -> Option<Pid> {
    lazy_static! {
        static ref RE: regex::bytes::Regex =
            regex::bytes::Regex::new(r"(?-u)^\d+ \(.+\) \w (\d+)").unwrap();
    }
    let caps = RE.captures(stat)?;
    std::str::from_utf8(caps.get(1)?.as_bytes())
        .ok()?
        .parse::<Pid>()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cpu_ticks() {
        let stat = "42 (a) b) S 1 42 42 0 -1 4194560 3000 0 0 0 250 30 0 0 20 0 4 0 100 0 0";
        assert_eq!(get_cpu_ticks(stat), Some(280));
        assert_eq!(get_cpu_ticks("42 (a) S 1"), None);
    }

    #[test]
    fn test_cpu_time_grows_while_busy() {
        let thread = Thread::new(unsafe { libc::gettid() }).unwrap();
        let before = thread.cpu_time().unwrap().unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(200) {
            std::hint::black_box(());
        }
        let used = thread.cpu_time().unwrap().unwrap() - before;
        assert!(used >= Duration::from_millis(100), "used {used:?}");
    }

    #[test]
    fn test_cpu_time_is_per_thread() {
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let idle = std::thread::spawn(move || {
            tid_tx.send(unsafe { libc::gettid() }).unwrap();
            let _ = stop_rx.recv();
        });
        let thread = Thread::new(tid_rx.recv().unwrap()).unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(200) {
            std::hint::black_box(());
        }
        let used = thread.cpu_time().unwrap().unwrap();
        stop_tx.send(()).unwrap();
        idle.join().unwrap();

        assert!(used < Duration::from_millis(50), "used {used:?}");
    }

    #[test]
    fn test_parse_active_stat() {
        assert_eq!(get_active_status(b"1234 (bash) S 1233"), Some(b'S'));
        assert_eq!(get_active_status(b"1234 (with space) R 1233"), Some(b'R'));
        assert_eq!(get_active_status(b"1234"), None);
        assert_eq!(get_active_status(b")"), None);
        assert_eq!(get_active_status(b")))"), None);
        assert_eq!(get_active_status(b"1234 (bash)S"), None);
        assert_eq!(get_active_status(b"1234)SSSS"), None);
        assert_eq!(
            get_active_status(b"15379 (ipython) t 9898 15379 9898 34816"),
            Some(b't')
        );
        // comm may itself contain `)`:
        assert_eq!(
            get_active_status(b"83 (Thread.(<lambda>)) S 1 19"),
            Some(b'S')
        );
        // Invalid UTF-8 and whitespace:
        assert_eq!(get_active_status(b"83 (\xc3\x28)) S ) R 1 19"), Some(b'R'));
    }

    #[test]
    fn test_parse_ppid_stat() {
        assert_eq!(get_ppid_status(b"1234 (bash) S 1233"), Some(1233));
        assert_eq!(get_ppid_status(b"1234 (with space) R 1233"), Some(1233));
        assert_eq!(get_ppid_status(b"1234"), None);
        assert_eq!(get_ppid_status(b")"), None);
        assert_eq!(get_ppid_status(b")))"), None);
        assert_eq!(get_ppid_status(b"1234 (bash)S"), None);
        assert_eq!(get_ppid_status(b"1234)SSSS"), None);
        assert_eq!(
            get_ppid_status(b"15379 (ipython) t 9898 15379 9898 34816"),
            Some(9898)
        );
        // comm may itself contain `)`:
        assert_eq!(get_ppid_status(b"83 (Thread.(<lambda>)) S 1 19"), Some(1));
        // Invalid UTF-8 and whitespace:
        assert_eq!(get_ppid_status(b"83 (\xc3\x28)) S ) R 1 19"), Some(1));
    }

    /// Regression test for #117: a seize leak when waitpid in ThreadLock::new
    /// returns EINTR before the lock is constructed.
    #[test]
    fn test_threadlock_leak_on_waitpid_eintr() {
        crate::retry_flaky(threadlock_leak_on_waitpid_eintr);
    }

    fn threadlock_leak_on_waitpid_eintr() {
        use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
        use nix::unistd::Pid;
        use std::process::Command;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let child_pid = Pid::from_raw(child.id() as i32);
        thread::sleep(Duration::from_millis(20));

        extern "C" fn noop(_: libc::c_int) {}
        let action = SigAction::new(SigHandler::Handler(noop), SaFlags::empty(), SigSet::empty());
        let prior = unsafe { sigaction(Signal::SIGUSR1, &action).unwrap() };

        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
        let tgid = std::process::id() as libc::pid_t;
        let stop = Arc::new(AtomicBool::new(false));
        let helper = {
            let stop = stop.clone();
            thread::spawn(move || {
                // Leave the thread time between the signals. Otherwise it can spend all its time
                // in the signal handler, e.g. while `ThreadLock`'s drop waits for the thread to
                // stop, and never get to return the error that stops us.
                while !stop.load(Ordering::Relaxed) {
                    unsafe {
                        libc::syscall(libc::SYS_tgkill, tgid, tid, libc::SIGUSR1);
                    }
                    thread::sleep(Duration::from_micros(20));
                }
            })
        };

        let mut first_err = None;
        for _ in 0..20000 {
            if let Err(e) = ThreadLock::new(child_pid, true) {
                first_err = Some(e);
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        helper.join().unwrap();
        unsafe {
            sigaction(Signal::SIGUSR1, &prior).unwrap();
        }

        let first_err = first_err.expect("EINTR race did not fire in 20000 attempts");

        let second_err = match ThreadLock::new(child_pid, true) {
            Ok(lock) => {
                drop(lock);
                None
            }
            Err(e) => Some(e),
        };
        let _ = child.kill();
        let _ = child.wait();

        if let Some(e) = second_err {
            panic!("seize leaked: first={:?}, second={:?}", first_err, e);
        }
    }

    /// Whether the process is a zombie or gone, i.e. all that is left is for its parent to reap it
    fn is_dead(pid: libc::pid_t) -> bool {
        match std::fs::read(format!("/proc/{pid}/stat")) {
            Ok(stat) => matches!(get_active_status(&stat), Some(b'Z' | b'X')),
            Err(_) => true,
        }
    }

    /// Locks a process with many threads over and over until it exits on its own, like a profiler
    /// that samples it every few milliseconds. The process then dies while some of its threads
    /// are being locked or released.
    ///
    /// The race is narrow, so this needs a few hundred rounds to fire reliably without the fixes.
    #[test]
    fn test_lock_while_process_exits() {
        use std::time::Duration;

        // Without the fixes, locking can block forever as well
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            lock_while_process_exits();
            let _ = done_tx.send(());
        });
        match done_rx.recv_timeout(Duration::from_secs(120)) {
            Ok(()) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("locking got stuck"),
            // The panic message of the worker is already printed
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("see above"),
        }
    }

    fn lock_while_process_exits() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        const THREADS: usize = 16;
        let script = format!(
            "import threading, time\n\
             for _ in range({THREADS}): threading.Thread(target=time.sleep, args=(60,), daemon=True).start()\n\
             time.sleep(0.02)"
        );
        if Command::new("python3")
            .arg("-V")
            .stdout(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("python3 is not available, skipping");
            return;
        }

        for round in 0..400 {
            let mut child = Command::new("python3")
                .args(["-c", &script])
                .spawn()
                .unwrap();
            let pid = child.id() as libc::pid_t;
            let process = Process::new(pid).unwrap();

            let deadline = Instant::now() + Duration::from_secs(10);
            while !is_dead(pid) {
                assert!(Instant::now() < deadline, "process did not exit");
                let _ = process.lock();
            }

            // The process is dead, so this must not take long. If it does, some of its threads
            // are still held by us.
            let deadline = Instant::now() + Duration::from_secs(5);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    // We took the exit status away from the parent, which is us
                    Err(e) => panic!("round {round}: exit status was taken: {e}"),
                    Ok(None) if Instant::now() > deadline => {
                        let tasks = format!("/proc/{pid}/task");
                        let left = std::fs::read_dir(&tasks).map_or(0, |d| d.count());
                        let _ = child.kill();
                        panic!("round {round}: process is stuck with {left} threads left");
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                }
            };
            assert!(status.success(), "round {round}: {status:?}");
        }
    }

    #[test]
    fn test_thread_name() {
        use std::sync::mpsc;
        use std::thread;

        let (tid_tx, tid_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let name = std::ffi::CString::new("rp-named-thread").unwrap();
            unsafe {
                libc::prctl(libc::PR_SET_NAME, name.as_ptr());
            }
            tid_tx.send(unsafe { libc::gettid() }).unwrap();
            let _ = done_rx.recv();
        });

        let tid = tid_rx.recv().unwrap();
        let name = Thread::new(tid).unwrap().thread_name().unwrap();
        done_tx.send(()).unwrap();
        handle.join().unwrap();

        assert_eq!(name.as_deref(), Some("rp-named-thread"));
    }

    #[test]
    fn test_thread_active_status() {
        use std::sync::mpsc;
        use std::thread;
        use std::time::{Duration, Instant};

        // We are reading our own stat file, so we are running
        let current = Thread::new(unsafe { libc::gettid() }).unwrap();
        assert_eq!(current.active_status().unwrap(), b'R');

        let (tid_tx, tid_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            tid_tx.send(unsafe { libc::gettid() }).unwrap();
            let _ = done_rx.recv();
        });

        // The blocked thread should be sleeping, once it reached the `recv`
        let blocked = Thread::new(tid_rx.recv().unwrap()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut status = blocked.active_status().unwrap();
        while status != b'S' && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
            status = blocked.active_status().unwrap();
        }
        done_tx.send(()).unwrap();
        handle.join().unwrap();

        assert_eq!(status as char, 'S');
    }
}
