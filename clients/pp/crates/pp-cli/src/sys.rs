// SPDX-License-Identifier: BUSL-1.1
//! The only module of the workspace allowed to use `unsafe` (plan H6): thin wrappers over libc for
//! the core-dump limit, non-dumpability, the effective uid, `access(X_OK)`, sending a signal,
//! re-raising one, peeking whether a socket's peer has closed, starting and reaping the child with `posix_spawn` and `waitpid` (card G3), and,
//! on macOS, the one call into the pp-agent XPC shim (plan 2026-11-27 R2, `shim/pp_agent_xpc.m`).
//! Every `unsafe` block is a libc call (or a short sequence of them on local values) and carries a
//! `// SAFETY:` comment.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::io::PipeReader;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use pp_core::program::{ExecProbe, Probe};
use zeroize::{Zeroize, Zeroizing};

/// Before any secret exists (plan Q16): `RLIMIT_CORE` = 0 (inherited by the child, so its core
/// cannot carry a value either) and, on Linux, `PR_SET_DUMPABLE` = 0 (no core, no ptrace attach
/// by other same-user processes, `/proc/<pid>/mem` closed); on macOS `PT_DENY_ATTACH`. Best
/// effort: a failure is ignored.
pub fn harden() {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `setrlimit` reads the `rlimit` struct we pass by reference and has no other effect
    // on memory.
    let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` takes integer arguments only.
        let zero: libc::c_ulong = 0;
        let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, zero, zero, zero, zero) };
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `ptrace(PT_DENY_ATTACH, 0, NULL, 0)` takes no pointer that is dereferenced.
        let _ = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    }
}

/// The effective user id (for the config directory and key file owner checks).
pub fn geteuid() -> u32 {
    // SAFETY: `geteuid` takes no argument and cannot fail.
    unsafe { libc::geteuid() }
}

/// `access(path, X_OK)`.
fn access_x(path: &Path) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated string that outlives the call; `access` only reads it.
    unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
}

/// The program probe of PROTOCOL.md §6.3: a regular file (following symlinks) for which
/// `access(X_OK)` succeeds.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccessProbe;

impl ExecProbe for AccessProbe {
    fn probe(&self, path: &Path) -> Probe {
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() => {
                if access_x(path) {
                    Probe::Executable
                } else {
                    Probe::NotExecutable
                }
            }
            _ => Probe::NotAFile,
        }
    }
}

/// Sends `sig` to `pid`. `false` if it failed (the process is gone, or `pid` does not fit).
pub fn kill(pid: u32, sig: i32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill` takes integers only; `pid` is a positive process id, never 0 or -1.
    unsafe { libc::kill(pid, sig) == 0 }
}

/// Waits up to `timeout_ms` for `fd` to be readable (data, end of file or an error). `true` when
/// a `read` will not block, `false` on timeout (or `EINTR`: the caller just polls again).
pub fn wait_readable(fd: std::os::fd::RawFd, timeout_ms: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `p` is one valid `pollfd` on our stack, `nfds` is 1, and `poll` writes only its
    // `revents` field.
    let n = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    n > 0
}

/// Whether the peer of the stream socket `fd` has closed its end: a non-blocking `MSG_PEEK` of one
/// byte reads end of file (or the connection was reset). Takes no byte from the stream; `false`
/// while data waits or nothing has arrived.
pub fn peer_closed(fd: RawFd) -> bool {
    let mut b = [0u8; 1];
    // SAFETY: `recv` writes at most 1 byte into `b`, a local buffer of 1 byte; `MSG_PEEK` leaves
    // the byte in the socket and `MSG_DONTWAIT` makes the call return at once.
    let n = unsafe {
        libc::recv(
            fd,
            b.as_mut_ptr().cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if n >= 0 {
        return n == 0;
    }
    !matches!(
        std::io::Error::last_os_error().kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

/// Resets `sig` to its default disposition, unblocks it and raises it on this process, so the
/// caller sees pp die of the same signal as its child (plan Q16). Returns if the signal did not
/// terminate the process (for example `SIGCHLD`); the caller then exits 128 + N.
pub fn reraise(sig: i32) {
    // SAFETY: `signal` with `SIG_DFL` installs no handler code; `sig` is a plain integer (an
    // invalid one makes the call fail with EINVAL).
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
    }
    // SAFETY: `sigemptyset`/`sigaddset` write only into `set`, a zero-initialised local
    // `sigset_t`; `pthread_sigmask` reads `set` and writes nothing back (old set is NULL).
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
    // SAFETY: `raise` takes an integer and delivers the signal to the calling thread.
    unsafe {
        libc::raise(sig);
    }
}

// ---------------------------------------------------------------------------------------------
// Spawning the child (card G3, PROTOCOL.md §14.1 "Starting the child")

/// A NULL-terminated array of C strings (an `argv` or an `envp`) whose bytes live in one
/// pp-owned, preallocated buffer. The buffer never grows after it is filled, so no copy of it is
/// ever left behind by a reallocation; [`spawn`] wipes it as soon as `posix_spawn` returns, and it
/// is zeroized again (whole capacity) on drop.
pub struct CStrBlock {
    bytes: Zeroizing<Vec<u8>>,
    starts: Vec<usize>,
}

impl CStrBlock {
    /// One C string per entry, each the concatenation of its parts (an environment entry is
    /// `[name, b"=", value]`). `None` if a part contains a NUL byte; whatever was copied so far
    /// is zeroized on the way out.
    pub fn new(entries: &[&[&[u8]]]) -> Option<CStrBlock> {
        let total: usize = entries
            .iter()
            .map(|e| e.iter().map(|p| p.len()).sum::<usize>() + 1)
            .sum();
        let mut bytes = Zeroizing::new(Vec::with_capacity(total));
        let mut starts = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.iter().any(|p| p.contains(&0)) {
                return None;
            }
            starts.push(bytes.len());
            for part in *entry {
                bytes.extend_from_slice(part);
            }
            bytes.push(0);
        }
        debug_assert!(bytes.len() == total && bytes.capacity() >= total);
        Some(CStrBlock { bytes, starts })
    }

    /// The pointer array `posix_spawn` takes, NULL-terminated. Valid while `self` is neither
    /// dropped nor moved; its contents become empty strings once [`CStrBlock::wipe`] ran.
    fn pointers(&mut self) -> Vec<*mut libc::c_char> {
        let base = self.bytes.as_mut_ptr();
        self.starts
            .iter()
            .map(|s| base.wrapping_add(*s).cast::<libc::c_char>())
            .chain(std::iter::once(std::ptr::null_mut()))
            .collect()
    }

    /// Overwrites every byte with zero, keeping the allocation (and its length).
    pub fn wipe(&mut self) {
        self.bytes.as_mut_slice().zeroize();
    }

    #[cfg(test)]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The child's stdout and stderr (PROTOCOL.md §14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stdio {
    /// New pipes, read by pp and masked.
    Piped,
    /// `--no-masking`: pp's own fds 1 and 2, left to the child as they are.
    Inherit,
}

/// A started child: its pid and, with [`Stdio::Piped`], the read ends of its stdout and stderr
/// pipes (`None` with [`Stdio::Inherit`]).
#[derive(Debug)]
pub struct Spawned {
    pub pid: u32,
    pub stdout: Option<PipeReader>,
    pub stderr: Option<PipeReader>,
}

fn check(rc: libc::c_int) -> std::io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(rc))
    }
}

/// `posix_spawn_file_actions_t`, initialised, boxed so it never moves, destroyed on drop.
struct FileActions(Box<MaybeUninit<libc::posix_spawn_file_actions_t>>);

impl FileActions {
    fn new() -> std::io::Result<FileActions> {
        let mut b = Box::new(MaybeUninit::uninit());
        // SAFETY: `b` is writable storage for one `posix_spawn_file_actions_t`; `init` fills it.
        check(unsafe { libc::posix_spawn_file_actions_init(b.as_mut_ptr()) })?;
        Ok(FileActions(b))
    }

    fn ptr(&mut self) -> *mut libc::posix_spawn_file_actions_t {
        self.0.as_mut_ptr()
    }

    fn dup2(&mut self, fd: RawFd, to: RawFd) -> std::io::Result<()> {
        // SAFETY: `self` holds an initialised file-actions object; the call takes two integers.
        check(unsafe { libc::posix_spawn_file_actions_adddup2(self.ptr(), fd, to) })
    }

    /// The child changes into `dir` before exec, without pp ever changing its own (process-wide)
    /// working directory. glibc 2.29+ and macOS 10.15+.
    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    fn chdir(&mut self, dir: &CStr) -> std::io::Result<()> {
        // SAFETY: initialised file-actions object; `dir` is NUL-terminated and the
        // implementation copies it before returning.
        check(unsafe { libc::posix_spawn_file_actions_addchdir_np(self.ptr(), dir.as_ptr()) })
    }

    /// Every descriptor from 3 up is closed in the child, close-on-exec or not (glibc 2.34+).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn close_from_3(&mut self) -> std::io::Result<()> {
        // SAFETY: initialised file-actions object; the call takes an integer.
        check(unsafe { libc::posix_spawn_file_actions_addclosefrom_np(self.ptr(), 3) })
    }

    /// With `POSIX_SPAWN_CLOEXEC_DEFAULT` (macOS), `fd` is kept open in the child as it is.
    #[cfg(target_os = "macos")]
    fn inherit(&mut self, fd: RawFd) -> std::io::Result<()> {
        // SAFETY: initialised file-actions object; the call takes an integer. The function is in
        // libSystem since macOS 10.7 (declared below; the libc crate does not declare it).
        check(unsafe { posix_spawn_file_actions_addinherit_np(self.ptr(), fd) })
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn posix_spawn_file_actions_addinherit_np(
        actions: *mut libc::posix_spawn_file_actions_t,
        fd: libc::c_int,
    ) -> libc::c_int;
}

impl Drop for FileActions {
    fn drop(&mut self) {
        // SAFETY: the object was initialised in `new` and is destroyed exactly once, here.
        let _ = unsafe { libc::posix_spawn_file_actions_destroy(self.ptr()) };
    }
}

/// `posix_spawnattr_t`, initialised, boxed so it never moves, destroyed on drop.
struct SpawnAttr(Box<MaybeUninit<libc::posix_spawnattr_t>>);

impl SpawnAttr {
    fn new() -> std::io::Result<SpawnAttr> {
        let mut b = Box::new(MaybeUninit::uninit());
        // SAFETY: `b` is writable storage for one `posix_spawnattr_t`; `init` fills it.
        check(unsafe { libc::posix_spawnattr_init(b.as_mut_ptr()) })?;
        Ok(SpawnAttr(b))
    }

    fn ptr(&mut self) -> *mut libc::posix_spawnattr_t {
        self.0.as_mut_ptr()
    }

    /// The child starts with an empty signal mask and every catchable signal at its default
    /// disposition (pp ignores SIGPIPE, as every Rust program does, and its parent may have left
    /// others ignored), plus `extra` flags.
    fn reset_signals(&mut self, extra: libc::c_int) -> std::io::Result<()> {
        let flags = libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_SETSIGDEF | extra;
        let flags = libc::c_short::try_from(flags)
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `empty` and `all` are local `sigset_t`s that `sigemptyset`/`sigfillset` fully
        // initialise and `sigdelset` edits; the attribute object was initialised in `new`, and
        // the setters copy the sets.
        unsafe {
            let mut empty = MaybeUninit::<libc::sigset_t>::uninit();
            libc::sigemptyset(empty.as_mut_ptr());
            let empty = empty.assume_init();
            let mut all = MaybeUninit::<libc::sigset_t>::uninit();
            libc::sigfillset(all.as_mut_ptr());
            let mut all = all.assume_init();
            libc::sigdelset(&mut all, libc::SIGKILL);
            libc::sigdelset(&mut all, libc::SIGSTOP);
            check(libc::posix_spawnattr_setsigmask(self.ptr(), &empty))?;
            check(libc::posix_spawnattr_setsigdefault(self.ptr(), &all))?;
            check(libc::posix_spawnattr_setflags(self.ptr(), flags))
        }
    }
}

impl Drop for SpawnAttr {
    fn drop(&mut self) {
        // SAFETY: the object was initialised in `new` and is destroyed exactly once, here.
        let _ = unsafe { libc::posix_spawnattr_destroy(self.ptr()) };
    }
}

/// Starts `program` (an absolute path, used as is: no `PATH` search) with `argv` and exactly
/// the environment `envp`, in `cwd`. stdin is inherited; with [`Stdio::Piped`] stdout and stderr
/// are new pipes whose read ends are returned, with [`Stdio::Inherit`] (`--no-masking`) they are
/// pp's own fds 1 and 2; every other descriptor is closed in the child; the child's signal
/// mask is empty and its dispositions are the defaults; resource limits (`RLIMIT_CORE` = 0) are
/// inherited unchanged.
///
/// `envp` and `argv` are wiped as soon as `posix_spawn` returns, whether it succeeded or not, and
/// on every earlier failure too: when this returns, the only copy of the environment block is
/// the one the kernel placed in the child.
pub fn spawn(
    program: &CStr,
    argv: &mut CStrBlock,
    envp: &mut CStrBlock,
    cwd: &CStr,
    stdio: Stdio,
) -> std::io::Result<Spawned> {
    let r = spawn_inner(program, argv, envp, cwd, stdio);
    envp.wipe();
    argv.wipe();
    r
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
fn spawn_inner(
    program: &CStr,
    argv: &mut CStrBlock,
    envp: &mut CStrBlock,
    cwd: &CStr,
    stdio: Stdio,
) -> std::io::Result<Spawned> {
    let mut actions = FileActions::new()?;
    // `Piped`: both ends close-on-exec; the child gets the write ends only through `dup2` onto
    // 1 and 2. `Inherit`: no pipe and no `dup2`; fds 1 and 2 stay pp's own.
    let pipes = match stdio {
        Stdio::Piped => {
            let (out_r, out_w) = std::io::pipe()?;
            let (err_r, err_w) = std::io::pipe()?;
            let (ow, ew) = (out_w.as_raw_fd(), err_w.as_raw_fd());
            if ow <= 2 || ew <= 2 {
                // Only if pp started with 0, 1 or 2 closed (std reopens them on /dev/null at
                // start-up).
                return Err(std::io::Error::from_raw_os_error(libc::EBADF));
            }
            actions.dup2(ow, 1)?;
            actions.dup2(ew, 2)?;
            Some(((out_r, out_w), (err_r, err_w)))
        }
        Stdio::Inherit => None,
    };
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    actions.close_from_3()?;
    #[cfg(target_os = "macos")]
    {
        // `POSIX_SPAWN_CLOEXEC_DEFAULT` closes every descriptor not named here.
        actions.inherit(0)?;
        if stdio == Stdio::Inherit {
            actions.inherit(1)?;
            actions.inherit(2)?;
        }
    }
    actions.chdir(cwd)?;
    let mut attr = SpawnAttr::new()?;
    #[cfg(target_os = "macos")]
    attr.reset_signals(libc::POSIX_SPAWN_CLOEXEC_DEFAULT)?;
    #[cfg(not(target_os = "macos"))]
    attr.reset_signals(0)?;

    let argv_p = argv.pointers();
    let envp_p = envp.pointers();
    let mut pid: libc::pid_t = 0;
    // SAFETY: `program` and `cwd` are NUL-terminated; `argv_p` and `envp_p` are NULL-terminated
    // arrays of pointers to NUL-terminated strings inside `argv` and `envp`, which are neither
    // moved nor changed until the call returns; `actions` and `attr` are initialised. glibc and
    // macOS do not keep any of these pointers after `posix_spawn` returns.
    let rc = unsafe {
        libc::posix_spawn(
            &mut pid,
            program.as_ptr(),
            actions.ptr(),
            attr.ptr(),
            argv_p.as_ptr(),
            envp_p.as_ptr(),
        )
    };
    envp.wipe();
    argv.wipe();
    // The write ends close here, in pp, whatever `posix_spawn` answered.
    let (stdout, stderr) = match pipes {
        Some(((out_r, out_w), (err_r, err_w))) => {
            drop((out_w, err_w));
            (Some(out_r), Some(err_r))
        }
        None => (None, None),
    };
    check(rc)?;
    let pid = u32::try_from(pid).map_err(|_| std::io::Error::from_raw_os_error(libc::ECHILD))?;
    Ok(Spawned {
        pid,
        stdout,
        stderr,
    })
}

/// Other Unix systems: not built for (PROTOCOL.md §14.1 names Linux with glibc and macOS).
#[cfg(not(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos")))]
fn spawn_inner(
    _program: &CStr,
    _argv: &mut CStrBlock,
    _envp: &mut CStrBlock,
    _cwd: &CStr,
    _stdio: Stdio,
) -> std::io::Result<Spawned> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// The state of a child after a non-blocking `waitpid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reaped {
    Running,
    Exited(i32),
    Signaled(i32),
}

/// `waitpid(pid, WNOHANG)`: reaps `pid` if it has ended. `EINTR` counts as still running.
pub fn try_reap(pid: u32) -> std::io::Result<Reaped> {
    let pid = libc::pid_t::try_from(pid)
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ECHILD))?;
    let mut status: libc::c_int = 0;
    // SAFETY: `status` is a local integer that `waitpid` writes; `pid` is a positive process id,
    // so only that child is waited for.
    let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    if r == 0 {
        return Ok(Reaped::Running);
    }
    if r < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == std::io::ErrorKind::Interrupted {
            Ok(Reaped::Running)
        } else {
            Err(e)
        };
    }
    Ok(if libc::WIFEXITED(status) {
        Reaped::Exited(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Reaped::Signaled(libc::WTERMSIG(status))
    } else {
        Reaped::Running
    })
}

// pp-agent shim section: begin (workspace_policy.rs: no environment read in this section).

/// The reply buffer of [`agent_call`]: a point is 65 bytes and a signature 64 (plan 2026-11-27 R2).
#[cfg(target_os = "macos")]
const AGENT_OUT_CAP: usize = 128;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// `shim/pp_agent_xpc.h` (plan 2026-11-27 §2.3).
    fn pp_agent_call(
        op: u32,
        service: *const libc::c_char,
        requirement: *const libc::c_char,
        input: *const u8,
        input_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
        timeout_ms: u32,
    ) -> i32;
}

/// One call to pp-agent through the Objective-C shim (plan 2026-11-27 D3, D20): a new
/// `NSXPCConnection` to `service` that must satisfy `requirement`, at most `timeout_ms`. Returns
/// the shim's status (0–4, the agent's code; 100–104, the shim's) and, for status 0 only, the
/// reply's bytes.
#[cfg(target_os = "macos")]
pub fn agent_call(
    op: u32,
    service: &CStr,
    requirement: &CStr,
    input: &[u8],
    timeout_ms: u32,
) -> (i32, Vec<u8>) {
    let mut out = [0u8; AGENT_OUT_CAP];
    let mut out_len: usize = 0;
    // SAFETY: `service` and `requirement` are NUL-terminated strings, and `input` a slice of
    // `input.len()` bytes, all borrowed for the whole call; the shim only reads them. `out` is a
    // local buffer of `out.len()` writable bytes and `out_len` a local integer; the shim writes
    // at most `out_cap` bytes to `out`, and only before it returns (a late reply is dropped, D20).
    // The shim catches every Objective-C exception, so none unwinds into Rust.
    let status = unsafe {
        pp_agent_call(
            op,
            service.as_ptr(),
            requirement.as_ptr(),
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
            timeout_ms,
        )
    };
    agent_output(status, &out, out_len)
}

/// The bytes of a shim reply: only for status 0, and never past the buffer (`out_len` over the
/// buffer is a malformed reply, 102).
#[cfg(target_os = "macos")]
fn agent_output(status: i32, out: &[u8], out_len: usize) -> (i32, Vec<u8>) {
    if status != crate::agent::STATUS_OK {
        return (status, Vec::new());
    }
    match out.get(..out_len) {
        Some(bytes) => (status, bytes.to_vec()),
        None => (crate::agent::STATUS_BAD_REPLY, Vec::new()),
    }
}

// pp-agent shim section: end

#[cfg(all(test, target_os = "macos"))]
mod agent_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Never registered by anything (plan 2026-11-27 R2): an installed agent is never reached.
    const UNREGISTERED: &CStr = c"U8Q784665S.dev.papers-please.pp-agent.unregistered-for-tests";
    const REQUIREMENT: &CStr = c"anchor apple generic and identifier \"dev.papers-please.pp-agent.test\" and certificate leaf[subject.OU] = \"U8Q784665S\"";

    #[test]
    fn agent_call_to_an_unregistered_mach_service_answers_100_within_the_timeout_and_returns_no_bytes()
     {
        for op in [1, 2] {
            let t = Instant::now();
            let (status, bytes) = agent_call(op, UNREGISTERED, REQUIREMENT, &[], 10_000);
            assert_eq!((status, bytes.len()), (100, 0), "op {op}");
            assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        }
        let (status, bytes) = agent_call(3, UNREGISTERED, REQUIREMENT, b"base", 10_000);
        assert_eq!((status, bytes.len()), (100, 0));
    }

    #[test]
    fn agent_call_with_input_over_4096_bytes_or_an_unknown_op_answers_104_without_connecting() {
        // An unregistered service would answer 100 had the shim connected.
        let big = vec![b'a'; 4097];
        assert_eq!(
            agent_call(3, UNREGISTERED, REQUIREMENT, &big, 10_000).0,
            104
        );
        for op in [0, 4, 99, u32::MAX] {
            assert_eq!(
                agent_call(op, UNREGISTERED, REQUIREMENT, &[], 10_000).0,
                104,
                "op {op}"
            );
        }
        // Input to an operation that takes none.
        for op in [1, 2] {
            assert_eq!(
                agent_call(op, UNREGISTERED, REQUIREMENT, b"x", 10_000).0,
                104,
                "op {op}"
            );
        }
        // 4096 bytes is accepted (and so reaches the missing service).
        let max = vec![b'a'; 4096];
        assert_eq!(
            agent_call(3, UNREGISTERED, REQUIREMENT, &max, 10_000).0,
            100
        );
    }

    #[test]
    fn a_requirement_string_that_does_not_compile_answers_104() {
        for bad in [
            c"this is not a requirement",
            c"anchor apple generic and not entitlement[\"x\"] exists",
            c"",
        ] {
            assert_eq!(
                agent_call(1, UNREGISTERED, bad, &[], 10_000).0,
                104,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_shim_refuses_null_pointers_with_104() {
        let mut out = [0u8; 8];
        let mut out_len: usize = 7;
        let svc = UNREGISTERED.as_ptr();
        let req = REQUIREMENT.as_ptr();
        let no_str: *const libc::c_char = std::ptr::null();
        let none: *const u8 = std::ptr::null();
        let o = out.as_mut_ptr();
        // SAFETY: every non-null pointer is valid for its length; the shim must refuse the null
        // ones before touching anything.
        let calls = unsafe {
            [
                pp_agent_call(1, no_str, req, none, 0, o, 8, &mut out_len, 1000),
                pp_agent_call(1, svc, no_str, none, 0, o, 8, &mut out_len, 1000),
                pp_agent_call(3, svc, req, none, 4, o, 8, &mut out_len, 1000),
                pp_agent_call(
                    1,
                    svc,
                    req,
                    none,
                    0,
                    std::ptr::null_mut(),
                    8,
                    &mut out_len,
                    1000,
                ),
                pp_agent_call(1, svc, req, none, 0, o, 8, std::ptr::null_mut(), 1000),
            ]
        };
        assert_eq!(calls, [104; 5]);
        assert_eq!(out_len, 0);
    }

    unsafe extern "C" {
        /// `shim/pp_agent_xpc.h`: the pure reply classification (review S2).
        fn pp_agent_classify(
            has_data: libc::c_int,
            data_len: usize,
            code: i64,
            out_cap: usize,
        ) -> i32;
    }

    fn classify(has_data: bool, data_len: usize, code: i64, out_cap: usize) -> i32 {
        // SAFETY: a pure C function over integers; it touches no memory.
        unsafe { pp_agent_classify(libc::c_int::from(has_data), data_len, code, out_cap) }
    }

    #[test]
    fn the_shim_classifies_every_reply_as_the_plan_says() {
        // ok: data required, at most out_cap bytes (the lengths are agent.rs's to check).
        assert_eq!(classify(true, 65, 0, 128), 0);
        assert_eq!(classify(true, 64, 0, 128), 0);
        assert_eq!(classify(true, 0, 0, 128), 0);
        assert_eq!(classify(true, 128, 0, 128), 0);
        assert_eq!(classify(true, 129, 0, 128), 102);
        assert_eq!(classify(true, usize::MAX, 0, 128), 102);
        assert_eq!(classify(false, 0, 0, 128), 102);
        // noKey, keyExists, refused, failed: passed through without data, 102 with any.
        for code in 1..=4 {
            assert_eq!(
                classify(false, 0, code, 128),
                i32::try_from(code).unwrap(),
                "{code}"
            );
            assert_eq!(classify(true, 0, code, 128), 102, "{code}");
            assert_eq!(classify(true, 65, code, 128), 102, "{code}");
        }
        // Any other code, with or without data.
        for code in [-1, 5, 99, 100, 104, 999, i64::MAX, i64::MIN] {
            assert_eq!(classify(false, 0, code, 128), 102, "{code}");
            assert_eq!(classify(true, 65, code, 128), 102, "{code}");
        }
    }

    #[test]
    fn agent_output_returns_bytes_only_for_ok_and_never_past_the_buffer() {
        let buf = [7u8; AGENT_OUT_CAP];
        assert_eq!(agent_output(0, &buf, 65), (0, vec![7u8; 65]));
        assert_eq!(agent_output(0, &buf, 0), (0, vec![]));
        assert_eq!(
            agent_output(0, &buf, AGENT_OUT_CAP),
            (0, vec![7u8; AGENT_OUT_CAP])
        );
        assert_eq!(agent_output(0, &buf, AGENT_OUT_CAP + 1), (102, vec![]));
        assert_eq!(agent_output(0, &buf, usize::MAX), (102, vec![]));
        for status in [1, 2, 3, 4, 100, 101, 102, 103, 104] {
            assert_eq!(agent_output(status, &buf, 65), (status, vec![]), "{status}");
        }
    }
}

/// Test only (hardening Q12, T2): a copy of every byte of `v`'s allocation, `[0, capacity)`,
/// spare capacity included, so a test can see whether a wipe reached the bytes past `len`. Safe
/// Rust cannot read spare capacity.
///
/// The caller must have created `v` fully initialised (`vec![0u8; cap]`, then `clear()`) and
/// never reallocated it: then every byte of the allocation has been written, by the constructor
/// or since, and none was ever de-initialised.
#[cfg(test)]
#[allow(clippy::ptr_arg)] // the capacity is the point
pub(crate) fn whole_allocation(v: &Vec<u8>) -> Vec<u8> {
    // SAFETY: `v.as_ptr()` points to an allocation of `v.capacity()` bytes owned by `v`, which is
    // borrowed (so neither freed nor written) for the duration of the copy; `u8` has no invalid
    // values, and by the caller's contract every byte of it was initialised.
    unsafe { std::slice::from_raw_parts(v.as_ptr(), v.capacity()) }.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_probe_tells_executable_from_plain_files_and_directories() {
        assert_eq!(AccessProbe.probe(Path::new("/bin/sh")), Probe::Executable);
        assert_eq!(AccessProbe.probe(Path::new("/")), Probe::NotAFile);
        assert_eq!(
            AccessProbe.probe(Path::new("/no/such/file")),
            Probe::NotAFile
        );
        let f = tempfile::NamedTempFile::new().unwrap();
        // Root may execute any file with an x bit; a 0600 file has none.
        assert_eq!(AccessProbe.probe(f.path()), Probe::NotExecutable);
    }

    #[test]
    fn wait_readable_times_out_on_an_empty_pipe_and_sees_end_of_file() {
        use std::os::fd::AsRawFd;
        let (r, w) = std::io::pipe().unwrap();
        assert!(!wait_readable(r.as_raw_fd(), 50));
        drop(w);
        assert!(wait_readable(r.as_raw_fd(), 50));
    }

    fn read_all(mut r: impl std::io::Read) -> String {
        let mut s = String::new();
        r.read_to_string(&mut s).unwrap();
        s
    }

    fn reap(pid: u32) -> Reaped {
        loop {
            match try_reap(pid).unwrap() {
                Reaped::Running => std::thread::sleep(std::time::Duration::from_millis(5)),
                done => return done,
            }
        }
    }

    fn sh(script: &str, arg0: &str) -> CStrBlock {
        CStrBlock::new(&[
            &[arg0.as_bytes()],
            &[b"-c".as_slice()],
            &[script.as_bytes()],
        ])
        .unwrap()
    }

    const SH: &CStr = c"/bin/sh";

    #[test]
    fn g3_spawn_wipes_the_environment_and_argv_blocks_after_a_successful_spawn() {
        let mut env =
            CStrBlock::new(&[&[b"G3_SECRET".as_slice(), b"=", b"g3-value-0123456789"]]).unwrap();
        let mut argv = sh("printf %s \"$G3_SECRET\"; exit 3", "sh");
        assert!(env.bytes().windows(4).any(|w| w == b"g3-v"));
        let s = spawn(SH, &mut argv, &mut env, c"/", Stdio::Piped).unwrap();
        assert!(env.bytes().iter().all(|b| *b == 0), "env not wiped");
        assert!(argv.bytes().iter().all(|b| *b == 0), "argv not wiped");
        assert!(!env.bytes().is_empty());
        assert_eq!(read_all(s.stdout.unwrap()), "g3-value-0123456789");
        assert_eq!(reap(s.pid), Reaped::Exited(3));
    }

    #[test]
    fn g3_spawn_wipes_the_environment_block_when_the_spawn_fails() {
        let mut env =
            CStrBlock::new(&[&[b"G3_SECRET".as_slice(), b"=", b"g3-value-0123456789"]]).unwrap();
        let mut argv = sh(":", "x");
        let e = spawn(c"/no/such/program", &mut argv, &mut env, c"/", Stdio::Piped).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(env.bytes().iter().all(|b| *b == 0), "env not wiped");
    }

    #[test]
    fn g3_a_block_refuses_an_interior_nul() {
        assert!(CStrBlock::new(&[&[b"A".as_slice(), b"=", b"x\0y"]]).is_none());
    }

    #[test]
    fn g3_the_child_gets_arg0_the_cwd_and_only_the_given_environment() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = std::ffi::CString::new(
            std::fs::canonicalize(dir.path())
                .unwrap()
                .as_os_str()
                .as_bytes(),
        )
        .unwrap();
        let mut env = CStrBlock::new(&[&[b"ONLY=1".as_slice()]]).unwrap();
        // The shell's own argv: /proc on Linux, `ps` (KERN_PROCARGS2) on macOS.
        #[cfg(target_os = "linux")]
        const ARGV: &str = "tr '\\0' ' ' < /proc/$$/cmdline; echo";
        #[cfg(not(target_os = "linux"))]
        const ARGV: &str = "/bin/ps -ww -o args= -p $$";
        let mut argv = sh(
            &format!("pwd; {ARGV}; env | grep -v '^PWD=' | sort"),
            "custom-zero",
        );
        let s = spawn(SH, &mut argv, &mut env, &cwd, Stdio::Piped).unwrap();
        let out = read_all(s.stdout.unwrap());
        assert_eq!(reap(s.pid), Reaped::Exited(0));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], cwd.to_str().unwrap());
        assert!(lines[1].starts_with("custom-zero -c "), "{out}");
        // sh may add its own (SHLVL, _, OLDPWD); nothing of the test process's environment.
        assert!(lines.contains(&"ONLY=1"), "{out}");
        assert!(!out.contains("CARGO"), "{out}");
    }

    #[test]
    fn g3_the_child_writes_stderr_to_its_own_pipe() {
        let mut env = CStrBlock::new(&[]).unwrap();
        let mut argv = sh("echo out; echo err >&2", "sh");
        let s = spawn(SH, &mut argv, &mut env, c"/", Stdio::Piped).unwrap();
        assert_eq!(read_all(s.stdout.unwrap()), "out\n");
        assert_eq!(read_all(s.stderr.unwrap()), "err\n");
        assert_eq!(reap(s.pid), Reaped::Exited(0));
    }

    #[test]
    fn g3_a_child_killed_by_a_signal_is_reaped_as_signaled() {
        let mut env = CStrBlock::new(&[]).unwrap();
        let mut argv = sh("kill -TERM $$", "sh");
        let s = spawn(SH, &mut argv, &mut env, c"/", Stdio::Piped).unwrap();
        assert_eq!(reap(s.pid), Reaped::Signaled(libc::SIGTERM));
    }

    /// The shell's own numeric descriptors on macOS (no /proc): `lsof -F f` prints `p<pid>` and
    /// one `f<fd>` line each. No pipeline: a shell holds a pipeline's pipes while its first
    /// command runs, so `lsof -p $$ | …` would see them.
    #[cfg(target_os = "macos")]
    const LSOF_FDS: &str = "/usr/sbin/lsof -a -p $$ -d 0-65535 -F f";

    #[cfg(target_os = "macos")]
    fn lsof_fds(out: &str) -> Vec<&str> {
        out.lines().filter_map(|l| l.strip_prefix('f')).collect()
    }

    /// macOS has no /proc and its `ps` shows no ignored set (its `sigmask` reads 0 even for a
    /// blocked signal). So a shell sends itself each signal whose default action ends a process,
    /// from a sub-shell: one inherited ignored or blocked lets that sub-shell live, and its name
    /// is printed before the final `done`. (Stop and ignore-by-default signals cannot be probed
    /// by sending them.)
    #[cfg(target_os = "macos")]
    const SIGNAL_PROBE: &str = "for s in HUP INT QUIT ILL TRAP ABRT EMT FPE BUS SEGV SYS PIPE ALRM TERM XCPU XFSZ VTALRM PROF USR1 USR2; do /bin/sh -c \"kill -$s \\$\\$; exit 0\" && echo \"$s\"; done; echo done";

    /// The child inherits no descriptor but 0, 1 and 2, even one pp's own parent left open
    /// without close-on-exec; and starts with no blocked signal and no ignored one, although
    /// the Rust runtime ignores SIGPIPE in pp and the spawning thread blocks SIGUSR1.
    #[test]
    fn g3_the_child_gets_only_fds_0_1_2_an_empty_mask_and_default_dispositions() {
        // SAFETY: `dup` of fd 2 returns a new descriptor without FD_CLOEXEC (or -1); it is
        // closed below.
        let leaked = unsafe { libc::dup(2) };
        assert!(leaked > 2);
        // SAFETY: as in `reraise`: `set` is a local `sigset_t`, the old mask is written to `old`.
        let mut old: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGUSR1);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
        }
        let mut env = CStrBlock::new(&[]).unwrap();
        // No pipeline before `ls`: a shell creates a pipeline's pipes (its own fds 3, 4, 5) while
        // the first command already runs, so `ls /proc/$$/fd | …` races with the shell itself.
        #[cfg(target_os = "linux")]
        let script = "ls /proc/$$/fd; exec grep -E '^Sig(Blk|Ign)' /proc/self/status".to_owned();
        #[cfg(target_os = "macos")]
        let script = format!("{LSOF_FDS}; {SIGNAL_PROBE}");
        let mut argv = sh(&script, "sh");
        let s = spawn(SH, &mut argv, &mut env, c"/", Stdio::Piped);
        // SAFETY: restores this thread's mask from `old`; closes the descriptor we duplicated.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
            libc::close(leaked);
        }
        let s = s.unwrap();
        let out = read_all(s.stdout.unwrap());
        assert_eq!(reap(s.pid), Reaped::Exited(0));
        #[cfg(target_os = "linux")]
        assert_eq!(
            out,
            "0\n1\n2\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\n"
        );
        #[cfg(target_os = "macos")]
        {
            assert_eq!(lsof_fds(&out), ["0", "1", "2"], "{out}");
            let rest: Vec<&str> = out
                .lines()
                .filter(|l| !l.starts_with('f') && !l.starts_with('p'))
                .collect();
            assert_eq!(rest, ["done"], "a signal is ignored or blocked: {out}");
        }
    }

    /// Another pp thread that opens descriptors without close-on-exec while the child is being
    /// started (the non-atomic `pipe` + `fcntl` pattern, or a parent's leftovers) leaks none of
    /// them: the child's descriptor set does not depend on what other threads do.
    #[test]
    fn g3_descriptors_another_thread_opens_without_cloexec_during_the_spawn_never_reach_the_child()
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    // SAFETY: `dup` returns a new descriptor without FD_CLOEXEC (or -1), which
                    // this loop closes again; nothing else uses it.
                    let fds: Vec<libc::c_int> = (0..8).map(|_| unsafe { libc::dup(2) }).collect();
                    for fd in fds.into_iter().filter(|fd| *fd > 2) {
                        // SAFETY: closes a descriptor this loop opened.
                        unsafe { libc::close(fd) };
                    }
                }
            });
            for _ in 0..100 {
                let mut env = CStrBlock::new(&[]).unwrap();
                #[cfg(target_os = "linux")]
                let mut argv = sh("ls /proc/$$/fd", "sh");
                #[cfg(target_os = "macos")]
                // `; exit 0`: with one command, sh would exec lsof, and `$$` would be lsof.
                let mut argv = sh(&format!("{LSOF_FDS}; exit 0"), "sh");
                let s = spawn(SH, &mut argv, &mut env, c"/", Stdio::Piped).unwrap();
                let out = read_all(s.stdout.unwrap());
                assert_eq!(reap(s.pid), Reaped::Exited(0));
                #[cfg(target_os = "linux")]
                let leaked = out != "0\n1\n2\n";
                #[cfg(target_os = "macos")]
                let leaked = lsof_fds(&out) != ["0", "1", "2"];
                if leaked {
                    stop.store(true, Ordering::SeqCst);
                    panic!("the child inherited: {out:?}");
                }
            }
            stop.store(true, Ordering::SeqCst);
        });
    }

    /// `(device, inode)` of this process's own descriptor `fd`, by `fstat` on a duplicate.
    fn own_fd_id(fd: std::os::fd::BorrowedFd<'_>) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::File::from(fd.try_clone_to_owned().unwrap())
            .metadata()
            .unwrap();
        (m.dev(), m.ino())
    }

    /// `fstat` of the child's descriptors 5 and 6 (duplicates of its 1 and 2, given to `stat` as
    /// its stdin), printed as `<dev> <ino>` lines into a file, so the child's own stdout is never
    /// redirected. (`stat` of a `/dev/fd/N` path does not give a pipe's own identity on macOS.)
    #[cfg(target_os = "macos")]
    const STAT_5_6: &str = "/usr/bin/stat -f '%d %i' <&5; /usr/bin/stat -f '%d %i' <&6";
    #[cfg(not(target_os = "macos"))]
    const STAT_5_6: &str = "/usr/bin/stat -c '%d %i' - <&5; /usr/bin/stat -c '%d %i' - <&6";

    /// NM11 (b): with `Stdio::Inherit` the child's fds 1 and 2 are pp's own (same device and
    /// inode), and no pipe is made.
    #[test]
    fn spawn_with_inherit_gives_the_child_pps_own_fds_1_and_2_and_no_pipe() {
        use std::os::fd::AsFd;
        let dir = tempfile::tempdir().unwrap();
        let out = std::fs::canonicalize(dir.path()).unwrap().join("ids");
        let mut env = CStrBlock::new(&[]).unwrap();
        let mut argv = sh(
            &format!("exec 5>&1 6>&2; {{ {STAT_5_6}; }} > '{}'", out.display()),
            "sh",
        );
        let s = spawn(SH, &mut argv, &mut env, c"/", Stdio::Inherit).unwrap();
        assert!(s.stdout.is_none() && s.stderr.is_none(), "a pipe was made");
        assert_eq!(reap(s.pid), Reaped::Exited(0));
        let ids = std::fs::read_to_string(&out).unwrap();
        let own = [
            own_fd_id(std::io::stdout().as_fd()),
            own_fd_id(std::io::stderr().as_fd()),
        ];
        let want: String = own.iter().map(|(d, i)| format!("{d} {i}\n")).collect();
        assert_eq!(ids, want);
    }

    /// NM11 (b): with `Stdio::Inherit` the child still gets no descriptor beyond 0, 1 and 2,
    /// even one left open without close-on-exec.
    #[test]
    fn spawn_with_inherit_gives_the_child_only_fds_0_1_2() {
        // SAFETY: `dup` of fd 2 returns a new descriptor without FD_CLOEXEC (or -1); it is
        // closed below.
        let leaked = unsafe { libc::dup(2) };
        assert!(leaked > 2);
        let dir = tempfile::tempdir().unwrap();
        let out = std::fs::canonicalize(dir.path()).unwrap().join("fds");
        #[cfg(target_os = "linux")]
        let script = format!("ls /proc/$$/fd > '{}'", out.display());
        #[cfg(target_os = "macos")]
        let script = format!("{LSOF_FDS} > '{}'", out.display());
        let mut env = CStrBlock::new(&[]).unwrap();
        let mut argv = sh(&script, "sh");
        let s = spawn(SH, &mut argv, &mut env, c"/", Stdio::Inherit);
        // SAFETY: closes the descriptor we duplicated.
        unsafe { libc::close(leaked) };
        let s = s.unwrap();
        assert_eq!(reap(s.pid), Reaped::Exited(0));
        let got = std::fs::read_to_string(&out).unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(got, "0\n1\n2\n");
        #[cfg(target_os = "macos")]
        assert_eq!(lsof_fds(&got), ["0", "1", "2"], "{got}");
    }

    #[test]
    fn kill_refuses_pid_zero_and_overflowing_pids() {
        assert!(!kill(0, 0));
        assert!(!kill(u32::MAX, 0));
        assert!(kill(std::process::id(), 0));
    }
}
