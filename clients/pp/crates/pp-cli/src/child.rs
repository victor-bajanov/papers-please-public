// SPDX-License-Identifier: BUSL-1.1
//! Spawning the child, masking its output and passing its exit through (plan Q16 as amended,
//! PROTOCOL.md §14.1).
//!
//! The child is the bound `program` with `arg0 = argv[0]`, `argv[1..]`, the bound `cwd`, and an
//! environment built from nothing: [`pp_core::childenv::child_env_base`] (computed before the
//! request) and then the released variables, which override. stdin is inherited; stdout and
//! stderr are pipes, each pumped through its own [`MaskStream`], unless `--no-masking`
//! ([`Output::Inherit`]): then they are pp's own fds 1 and 2, nothing is pumped and there is no
//! drain.
//!
//! The child is started with `posix_spawn` ([`sys::spawn`], card G3), not `std::process::Command`:
//! `argv` and `envp` are built in pp-owned buffers ([`sys::CStrBlock`]), the released values are
//! copied straight from their `SecretValue` into the environment buffer (no `String`, no
//! `format!`, no `set_var`), and the buffer is zeroized as soon as `posix_spawn` returns, on
//! success and on failure. Every descriptor but 0, 1 and 2 is closed in the child, its signal mask
//! is empty and its dispositions are the defaults; `RLIMIT_CORE` = 0 is inherited.
//!
//! While the child runs, SIGTERM and SIGHUP sent to pp are forwarded to it; SIGINT and SIGQUIT
//! are not (the terminal sends them to the whole foreground group). Only this thread reaps the
//! child, and it forwards only before reaping, so a signal never reaches a reused pid.
//!
//! After the child is reaped, a descendant may still hold the pipes (`cmd &`). pp keeps pumping
//! for at most [`DRAIN`], and any watched signal (INT, TERM, HUP, QUIT) ends the drain at once
//! (review C9 M2): the pumps stop, the caller purges every secret and exits 128 + N. After the
//! drain bound pp stops pumping and exits with the child's status; a descendant that writes later
//! gets `EPIPE`/`SIGPIPE`.

use std::ffi::{CString, OsString};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pp_hpke::SecretValue;
use pp_mask::{MaskStream, Masker};
use zeroize::{Zeroize, Zeroizing};

use crate::exit::{Failure, INTERNAL};
use crate::out;
use crate::signals::{SIGHUP, SIGTERM, Signals};
use crate::sys;

const READ_CHUNK: usize = 64 * 1024;
const REAP_TICK: Duration = Duration::from_millis(10);
/// How often a pump looks at its stop flag while the pipe is idle.
const PUMP_POLL_MS: i32 = 20;
/// The longest pp keeps pumping after the child exited (descendants holding the pipes).
pub const DRAIN: Duration = Duration::from_secs(3);

/// How the child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Code(u8),
    Signal(i32),
    /// pp got this signal after the child exited, while its output was still open.
    Interrupted(i32),
}

impl Ended {
    /// `None` while the child runs.
    fn from_reaped(r: sys::Reaped) -> Option<Ended> {
        match r {
            sys::Reaped::Running => None,
            sys::Reaped::Exited(c) => Some(Ended::Code(u8::try_from(c & 0xff).unwrap_or(1))),
            sys::Reaped::Signaled(s) => Some(Ended::Signal(s)),
        }
    }
}

/// What is spawned.
pub struct Spec<'a> {
    pub program: &'a str,
    pub argv: &'a [String],
    pub cwd: &'a str,
    /// `child_env_base`'s result.
    pub base_env: &'a [(OsString, OsString)],
    /// `(name, value)` from `open_release`.
    pub released: &'a [(String, SecretValue)],
}

/// The capacity of a pump's `masked` buffer: the most one `push` of up to [`READ_CHUNK`] bytes (or
/// a `finish`) can emit, so the buffer is never reallocated (PP-1: a reallocation frees the old
/// buffer without wiping it). A push emits each byte of `held ‖ input` at most once, at most
/// `held_max + READ_CHUNK` bytes, plus one [`MARKER`](pp_mask::MARKER) per concealed run; two
/// markers emitted together are separated by at least one released byte (runs never touch), so
/// there are at most one more markers than released bytes.
fn masked_capacity(held_max: usize) -> usize {
    let released = held_max.saturating_add(READ_CHUNK);
    let markers = released.saturating_add(1);
    released.saturating_add(pp_mask::MARKER.len().saturating_mul(markers))
}

/// One output pump: wait (stoppable), read, mask, write, wipe. On the first write error (the
/// reader of pp's stdout or stderr went away, as with `| head -1`) it returns, which closes the
/// read end, so the child gets `EPIPE`/`SIGPIPE` exactly as it would without pp (C10 #1). When
/// `stop` is set it returns without emitting what the masker still holds (the stream is wiped on
/// drop). `held_max` is the masker's [`Masker::max_held_back`].
fn pump(
    mut src: impl Read + AsRawFd,
    stream: MaskStream<'_>,
    held_max: usize,
    write: fn(&[u8]) -> bool,
    stop: &AtomicBool,
) {
    let mut buf = Zeroizing::new(vec![0u8; READ_CHUNK]);
    // Created fully initialised (zeroed), then emptied: its whole allocation is defined bytes,
    // which the wipe tests read.
    let mut masked = Zeroizing::new(vec![0u8; masked_capacity(held_max)]);
    masked.clear();
    let fd = src.as_raw_fd();
    pump_loop(
        &mut || sys::wait_readable(fd, PUMP_POLL_MS),
        &mut |b| src.read(b),
        stream,
        &mut |d| write(d),
        stop,
        &mut buf,
        &mut masked,
    );
}

/// [`pump`]'s loop over buffers the caller owns (so tests can inspect them afterwards).
fn pump_loop(
    ready: &mut dyn FnMut() -> bool,
    read: &mut dyn FnMut(&mut [u8]) -> std::io::Result<usize>,
    mut stream: MaskStream<'_>,
    write: &mut dyn FnMut(&[u8]) -> bool,
    stop: &AtomicBool,
    buf: &mut [u8],
    masked: &mut Vec<u8>,
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        if !ready() {
            continue;
        }
        let n = match read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if !pump_chunk(&mut stream, buf, n, masked, write) {
            masked.zeroize();
            return;
        }
    }
    let capacity = masked.capacity();
    stream.finish(masked);
    assert_eq!(masked.capacity(), capacity, "pp: masked output buffer grew");
    if !masked.is_empty() {
        let _ = write(masked);
    }
    masked.zeroize();
}

/// One chunk: masks `buf[..n]` into `masked`, wipes the bytes read, writes the masked bytes and
/// wipes them; on a write failure it returns `false` and the caller wipes the whole buffer.
///
/// Only `masked[..len]` is wiped per chunk, not its whole capacity (hardening Q12): pp-mask only
/// ever appends to `masked` (pinned by `pp-mask/tests/append_only.rs`), and `masked` is never
/// reallocated (asserted), so no byte past `len` was ever written. The output can be longer than
/// the `n` bytes read (a marker replaces a shorter value; one byte can release a held prefix), so
/// the wipe length is `len`, not `n`.
fn pump_chunk(
    stream: &mut MaskStream<'_>,
    buf: &mut [u8],
    n: usize,
    masked: &mut Vec<u8>,
    write: &mut dyn FnMut(&[u8]) -> bool,
) -> bool {
    let capacity = masked.capacity();
    stream.push(&buf[..n], masked);
    buf[..n].zeroize();
    assert_eq!(masked.capacity(), capacity, "pp: masked output buffer grew");
    if !masked.is_empty() && !write(masked) {
        return false; // the caller wipes the whole buffer
    }
    masked.as_mut_slice().zeroize();
    masked.clear();
    true
}

/// Where the child's stdout and stderr go (PROTOCOL.md §14.1).
#[derive(Clone, Copy)]
pub enum Output<'a> {
    /// Pipes, each pumped through its own stream of this masker.
    Masked(&'a Masker),
    /// `--no-masking`: pp's own fds 1 and 2, inherited; pp only reaps the child and forwards
    /// SIGTERM and SIGHUP.
    Inherit,
}

/// Spawns the child, pumps its output through the masker (or leaves it pp's own stdout and
/// stderr, with [`Output::Inherit`]) and waits for it.
pub fn run(spec: &Spec<'_>, output: Output<'_>, signals: &Signals) -> Result<Ended, Failure> {
    // Immediately before spawning: a signal that arrived since the last check (during the
    // re-check, review C9 M1) means the child never starts.
    if let Some(sig) = signals.take_any() {
        return Err(crate::exit::interrupted(sig, "before the command started"));
    }
    let not_started = || Failure::new(INTERNAL, "the command could not be started");
    let program = CString::new(spec.program).map_err(|_| not_started())?;
    let cwd = CString::new(spec.cwd).map_err(|_| not_started())?;
    let arg_parts: Vec<[&[u8]; 1]> = spec.argv.iter().map(|a| [a.as_bytes()]).collect();
    let arg_refs: Vec<&[&[u8]]> = arg_parts.iter().map(|p| p.as_slice()).collect();
    let mut argv = sys::CStrBlock::new(&arg_refs).ok_or_else(not_started)?;
    // The base environment, minus any name a released variable overrides, then the released
    // variables. Only references here: the one copy of each value is made into `envp`.
    let overridden = |k: &OsString| {
        spec.released
            .iter()
            .any(|(n, _)| k.as_bytes() == n.as_bytes())
    };
    let env_parts: Vec<[&[u8]; 3]> = spec
        .base_env
        .iter()
        .filter(|(k, _)| !overridden(k))
        .map(|(k, v)| [k.as_bytes(), b"=".as_slice(), v.as_bytes()])
        .chain(
            spec.released
                .iter()
                .map(|(n, v)| [n.as_bytes(), b"=".as_slice(), v.expose()]),
        )
        .collect();
    let env_refs: Vec<&[&[u8]]> = env_parts.iter().map(|p| p.as_slice()).collect();
    let mut envp = sys::CStrBlock::new(&env_refs).ok_or_else(not_started)?;
    let stdio = match output {
        Output::Masked(_) => sys::Stdio::Piped,
        Output::Inherit => sys::Stdio::Inherit,
    };
    let spawned = sys::spawn(&program, &mut argv, &mut envp, &cwd, stdio);
    // `spawn` wiped both blocks; dropping them frees zeroed memory.
    drop((envp, argv));
    let spawned = spawned.map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Failure::new(127, "command not found when starting it"),
        std::io::ErrorKind::PermissionDenied => {
            Failure::new(126, "command is not executable when starting it")
        }
        _ => not_started(),
    })?;
    let pid = spawned.pid;
    let (masker, stdout_r, stderr_r) = match pipes(output, spawned, signals) {
        Split::Pump(m, o, e) => (m, o, e),
        Split::Done(r) => return r,
    };
    let stop = AtomicBool::new(false);
    let done = AtomicUsize::new(0);
    let pumps = 2;

    std::thread::scope(|scope| {
        let (stop, done) = (&stop, &done);
        for (src, write) in [
            (stdout_r, out::child_stdout as fn(&[u8]) -> bool),
            (stderr_r, out::child_stderr),
        ] {
            let stream = masker.stream();
            let held_max = masker.max_held_back();
            scope.spawn(move || {
                pump(src, stream, held_max, write, stop);
                done.fetch_add(1, Ordering::SeqCst);
            });
        }
        let ended = match reap(pid, signals) {
            Ok(ended) => ended,
            Err(f) => {
                stop.store(true, Ordering::SeqCst);
                return Err(f);
            }
        };
        // The drain: bounded, and interruptible by any watched signal (review C9 M2).
        let drain_end = Instant::now() + DRAIN;
        let outcome = loop {
            if done.load(Ordering::SeqCst) >= pumps {
                break ended;
            }
            if let Some(sig) = signals.take_any() {
                break Ended::Interrupted(sig);
            }
            if Instant::now() >= drain_end {
                break ended;
            }
            std::thread::sleep(REAP_TICK);
        };
        // The scope joins the pumps, which see `stop` within one poll tick.
        stop.store(true, Ordering::SeqCst);
        Ok(outcome)
    })
}

/// What [`run`] does once the child is spawned.
enum Split<'m> {
    /// Pump these two pipes through this masker.
    Pump(&'m Masker, std::io::PipeReader, std::io::PipeReader),
    /// Nothing to pump: the child's outcome.
    Done(Result<Ended, Failure>),
}

/// Matches the spawned pipes to the output mode. With [`Output::Inherit`] the child is reaped
/// here.
fn pipes<'m>(output: Output<'m>, spawned: sys::Spawned, signals: &Signals) -> Split<'m> {
    let pid = spawned.pid;
    match (output, spawned.stdout, spawned.stderr) {
        (Output::Masked(m), Some(o), Some(e)) => Split::Pump(m, o, e),
        (Output::Inherit, None, None) => Split::Done(reap(pid, signals)),
        // `spawn` makes both pipes exactly when asked to; anything else is a bug. The child is
        // stopped and reaped (not left running or a zombie); its pipe ends are closed first so
        // it cannot block writing to them.
        (_, o, e) => {
            drop((o, e));
            let _ = sys::kill(pid, SIGTERM);
            let _ = reap(pid, signals);
            Split::Done(Err(Failure::new(INTERNAL, "lost track of the command")))
        }
    }
}

/// Waits for the child, forwarding SIGTERM and SIGHUP to it until it is reaped. Flags left from
/// while the child ran (a terminal Ctrl-C that the child also got, or a forwarded TERM) belong to
/// that phase and are cleared.
fn reap(pid: u32, signals: &Signals) -> Result<Ended, Failure> {
    let status = loop {
        for sig in [SIGTERM, SIGHUP] {
            if signals.take(sig) {
                let _ = sys::kill(pid, sig);
            }
        }
        match sys::try_reap(pid).map(Ended::from_reaped) {
            Ok(Some(ended)) => break Ok(ended),
            Ok(None) => std::thread::sleep(REAP_TICK),
            Err(e) => break Err(e),
        }
    };
    let ended = status.map_err(|_| Failure::new(INTERNAL, "lost track of the command"))?;
    while signals.take_any().is_some() {}
    Ok(ended)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use pp_mask::MARKER;
    use std::io::{Error, ErrorKind};

    const VALUE: &[u8] = b"s3cr3t-VALUE-0042";

    /// Both buffers as `pump` creates them.
    fn buffers(m: &Masker) -> (Vec<u8>, Vec<u8>) {
        let mut masked = vec![0u8; masked_capacity(m.max_held_back())];
        masked.clear();
        (vec![0u8; READ_CHUNK], masked)
    }

    /// Every byte of `v`'s allocation is zero and it holds nothing.
    fn wiped(v: &Vec<u8>) -> bool {
        v.is_empty() && crate::sys::whole_allocation(v).iter().all(|&b| b == 0)
    }

    /// Runs `chunks` through [`pump_chunk`] one by one, checking both buffers after each.
    fn run_chunks(m: &Masker, chunks: &[&[u8]]) -> Vec<u8> {
        let (mut buf, mut masked) = buffers(m);
        let (ptr, cap) = (masked.as_ptr(), masked.capacity());
        let mut stream = m.stream();
        let mut written = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            buf[..c.len()].copy_from_slice(c);
            let mut write = |d: &[u8]| {
                written.extend_from_slice(d);
                true
            };
            assert!(pump_chunk(
                &mut stream,
                &mut buf,
                c.len(),
                &mut masked,
                &mut write
            ));
            assert!(wiped(&masked), "masked after chunk {i}");
            assert!(buf.iter().all(|&b| b == 0), "buf after chunk {i}");
            assert_eq!(
                (masked.as_ptr(), masked.capacity()),
                (ptr, cap),
                "chunk {i}"
            );
        }
        stream.finish(&mut masked);
        written.extend_from_slice(&masked);
        written
    }

    #[test]
    fn after_every_chunk_both_buffers_are_wiped_even_when_output_outgrows_input() {
        let m = Masker::new(&[VALUE]).unwrap();
        // A chunk with a value: the 17-byte marker replaces it, so more comes out than went in.
        let short: &[u8] = b"ab";
        let v2: &[u8] = b"12345678";
        let m2 = Masker::new(&[v2]).unwrap();
        let out = run_chunks(&m2, &[short, b"x12345678y\n", b"z"]);
        assert_eq!(out, [b"abx".as_slice(), MARKER, b"y\nz"].concat());
        // A 1-byte chunk that releases a long held prefix.
        let out = run_chunks(&m, &[b"x=s3cr3t-VALUE-004", b"9", b"\n"]);
        assert_eq!(out, b"x=s3cr3t-VALUE-0049\n");
        // A full 64 KiB read, then 1-byte reads: nothing of the large chunk remains.
        let mut big = vec![b'a'; READ_CHUNK];
        big[100..100 + VALUE.len()].copy_from_slice(VALUE);
        big[READ_CHUNK - 5..].copy_from_slice(b"s3cr3");
        let out = run_chunks(&m, &[&big, b"t", b"-", b"!", b"\n"]);
        assert!(!out.windows(VALUE.len()).any(|w| w == VALUE));
        assert!(out.ends_with(b"s3cr3t-!\n"));
    }

    /// A scripted source for [`pump_loop`].
    enum Step {
        Data(&'static [u8]),
        Fail(ErrorKind),
        /// Data, then set `stop` (a cancel between chunks).
        DataThenStop(&'static [u8]),
    }

    struct Run {
        written: Vec<u8>,
        buf: Vec<u8>,
        masked: Vec<u8>,
        start: (*const u8, usize),
    }

    fn pump_script(m: &Masker, steps: Vec<Step>, write_ok: bool, stop_first: bool) -> Run {
        let (mut buf, mut masked) = buffers(m);
        let start = (masked.as_ptr(), masked.capacity());
        let stop = AtomicBool::new(stop_first);
        let mut steps = steps.into_iter();
        let mut written = Vec::new();
        let mut write = |d: &[u8]| {
            written.extend_from_slice(d);
            write_ok
        };
        let mut read = |b: &mut [u8]| match steps.next() {
            None => Ok(0),
            Some(Step::Fail(k)) => Err(Error::from(k)),
            Some(Step::Data(d)) => {
                b[..d.len()].copy_from_slice(d);
                Ok(d.len())
            }
            Some(Step::DataThenStop(d)) => {
                b[..d.len()].copy_from_slice(d);
                stop.store(true, Ordering::SeqCst);
                Ok(d.len())
            }
        };
        pump_loop(
            &mut || true,
            &mut read,
            m.stream(),
            &mut write,
            &stop,
            &mut buf,
            &mut masked,
        );
        Run {
            written,
            buf,
            masked,
            start,
        }
    }

    fn assert_wiped(r: &Run, what: &str) {
        assert!(wiped(&r.masked), "masked: {what}");
        assert!(r.buf.iter().all(|&b| b == 0), "buf: {what}");
        assert_eq!(
            (r.masked.as_ptr(), r.masked.capacity()),
            r.start,
            "masked reallocated: {what}"
        );
    }

    #[test]
    fn every_exit_path_leaves_both_buffers_wiped() {
        let m = Masker::new(&[VALUE]).unwrap();
        use Step::*;
        // End of file, with `finish` flushing a held prefix (the push itself writes nothing);
        // `write` true and false.
        for ok in [true, false] {
            let r = pump_script(&m, vec![Data(b"s3cr3t-VALUE-00")], ok, false);
            assert_wiped(&r, "eof");
            assert_eq!(r.written, b"s3cr3t-VALUE-00");
        }
        // A read error other than `Interrupted` ends the pump (no finish output after it).
        let r = pump_script(
            &m,
            vec![Data(b"x s3cr3t-VALUE-0042 y"), Fail(ErrorKind::BrokenPipe)],
            true,
            false,
        );
        assert_wiped(&r, "read error");
        assert_eq!(r.written, [b"x ".as_slice(), MARKER, b" y"].concat());
        // `Interrupted` is retried, then a normal read.
        let r = pump_script(
            &m,
            vec![Fail(ErrorKind::Interrupted), Data(b"after\n")],
            true,
            false,
        );
        assert_wiped(&r, "interrupted");
        assert_eq!(r.written, b"after\n");
        // `stop` before any read: nothing is read or written.
        let r = pump_script(&m, vec![Data(b"never")], true, true);
        assert_wiped(&r, "stop first");
        assert!(r.written.is_empty());
        // `stop` between chunks (cancel): what is held is not emitted.
        let r = pump_script(
            &m,
            vec![DataThenStop(b"one s3cr3t-VALUE"), Data(b"two")],
            true,
            false,
        );
        assert_wiped(&r, "stop between chunks");
        assert_eq!(r.written, b"one ");
        // `write` failing inside the loop.
        let r = pump_script(&m, vec![Data(b"first\n"), Data(b"second\n")], false, false);
        assert_wiped(&r, "write failed");
        assert_eq!(r.written, b"first\n");
    }

    /// PP-1: the largest form of the largest value, minus its last byte, then another byte. One
    /// push then releases every held byte at once; `masked` must not be reallocated (a `Vec`
    /// frees its old buffer unwiped).
    #[test]
    fn pp_1_the_largest_release_fits_without_reallocating() {
        let value = vec![0x01u8; 32_768];
        let m = Masker::new(&[&value]).unwrap();
        // JSON inside a JSON string: `\\u0001` per byte, the longest form of this value.
        let form: Vec<u8> = b"\\\\u0001".repeat(value.len());
        assert_eq!(form.len(), m.max_held_back());
        let mut payload = form[..form.len() - 1].to_vec();
        payload.push(b'Z');
        let chunks: Vec<&[u8]> = payload.chunks(READ_CHUNK).collect();
        let out = run_chunks(&m, &chunks);
        assert_eq!(out, payload);
    }

    #[test]
    fn the_capacity_bound_covers_one_marker_per_released_byte() {
        let r = 100 + READ_CHUNK;
        assert_eq!(masked_capacity(100), r + MARKER.len() * (r + 1));
        assert_eq!(masked_capacity(usize::MAX), usize::MAX);
    }

    fn sh_spec_run(script: &str, output: Output<'_>) -> (Result<Ended, Failure>, Duration) {
        let argv = ["sh".to_owned(), "-c".to_owned(), script.to_owned()];
        let spec = Spec {
            program: "/bin/sh",
            argv: &argv,
            cwd: "/",
            base_env: &[],
            released: &[],
        };
        let t = Instant::now();
        let r = run(&spec, output, &Signals::unregistered());
        (r, t.elapsed())
    }

    /// NM11 (c), (d): with `Output::Inherit` the exit status and a terminating signal are
    /// relayed as with the masker.
    #[test]
    fn inherit_relays_the_exit_status_and_the_signal() {
        assert_eq!(
            sh_spec_run("exit 7", Output::Inherit).0.unwrap(),
            Ended::Code(7)
        );
        assert_eq!(
            sh_spec_run("kill -TERM $$", Output::Inherit).0.unwrap(),
            Ended::Signal(libc::SIGTERM)
        );
    }

    /// NM11 (c): with `Output::Inherit` there is no drain: a descendant still holding the
    /// child's stdout does not keep pp waiting once the child is reaped.
    #[test]
    fn inherit_returns_when_the_child_is_reaped_without_a_drain() {
        let (r, took) = sh_spec_run("/bin/sleep 5 & exit 0", Output::Inherit);
        assert_eq!(r.unwrap(), Ended::Code(0));
        assert!(took < DRAIN, "took {took:?}");
    }

    /// CR #3: when the spawned pipes do not match the output mode (a bug; `spawn` makes both
    /// pipes exactly when asked to), the child is killed and reaped before the INTERNAL failure,
    /// not left running or a zombie.
    #[test]
    #[allow(
        clippy::zombie_processes,
        reason = "`pipes` reaps it; that is what is tested"
    )]
    fn a_pipe_mismatch_kills_and_reaps_the_child() {
        let m = Masker::new(&[VALUE]).unwrap();
        let child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let pid = child.id();
        let spawned = sys::Spawned {
            pid,
            stdout: None,
            stderr: None,
        };
        let t = Instant::now();
        let split = pipes(Output::Masked(&m), spawned, &Signals::unregistered());
        let Split::Done(Err(f)) = split else {
            panic!("expected the INTERNAL failure");
        };
        assert_eq!(f.code, INTERNAL);
        assert!(t.elapsed() < Duration::from_secs(4), "waited for the sleep");
        let after = sys::try_reap(pid);
        assert_eq!(
            after.err().and_then(|e| e.raw_os_error()),
            Some(libc::ECHILD),
            "the child was not reaped"
        );
    }
}
