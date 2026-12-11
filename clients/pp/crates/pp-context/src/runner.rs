// SPDX-License-Identifier: BUSL-1.1
//! Runs one child process under a deadline (plan C5): stdout is read on its own thread into a buffer
//! with a size cap (checked before the buffer grows), the deadline is enforced by `try_wait` polling
//! every 10 ms, and the child is killed on overrun. stdin is either closed or fed from its own
//! thread; stderr is discarded, so nothing the child prints reaches pp's terminal (H2).

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(10);
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunError {
    /// The deadline passed; the child was killed.
    TimedOut,
    /// The child could not be started, its output exceeded the cap, or reading failed.
    Failed,
}

pub(crate) struct RunOutput {
    /// The exit code, `None` when the child was killed by a signal.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
}

/// Kills `child`, reaps it, and fails with `e`.
fn abort(child: &mut Child, e: RunError) -> Result<RunOutput, RunError> {
    let _ = child.kill();
    let _ = child.wait();
    Err(e)
}

/// Runs `cmd` (whose environment, arguments and directory the caller has set) until `deadline`,
/// writing `input` (if any) to its stdin.
pub(crate) fn run(
    mut cmd: Command,
    input: Option<Vec<u8>>,
    deadline: Instant,
    cap: usize,
) -> Result<RunOutput, RunError> {
    if Instant::now() >= deadline {
        return Err(RunError::TimedOut);
    }
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| RunError::Failed)?;
    if let Some(input) = input {
        let Some(mut stdin) = child.stdin.take() else {
            return abort(&mut child, RunError::Failed);
        };
        // A write error (the child exited or was killed) simply ends the thread; dropping
        // `stdin` closes the pipe.
        let writer = std::thread::Builder::new()
            .name("pp-context-write".to_owned())
            .spawn(move || {
                let _ = stdin.write_all(&input);
            });
        if writer.is_err() {
            return abort(&mut child, RunError::Failed);
        }
    }
    let Some(mut stdout) = child.stdout.take() else {
        return abort(&mut child, RunError::Failed);
    };

    let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, RunError>>(1);
    let reader = std::thread::Builder::new()
        .name("pp-context-read".to_owned())
        .spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = vec![0u8; CHUNK];
            let result = loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => break Ok(buf),
                    Ok(n) => {
                        if buf.len() + n > cap {
                            // Dropping the pipe makes the child fail with EPIPE.
                            break Err(RunError::Failed);
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break Err(RunError::Failed),
                }
            };
            let _ = tx.send(result);
        });
    if reader.is_err() {
        return abort(&mut child, RunError::Failed);
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    return abort(&mut child, RunError::TimedOut);
                }
                std::thread::sleep(POLL.min(deadline - now));
            }
            Err(_) => {
                return abort(&mut child, RunError::Failed);
            }
        }
    };

    // The child has exited; a grandchild could still hold the pipe, so wait no longer than the
    // deadline, then leave the reader thread detached.
    let wait = deadline.saturating_duration_since(Instant::now());
    let stdout = match rx.recv_timeout(wait) {
        Ok(result) => result?,
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(RunError::TimedOut),
        Err(mpsc::RecvTimeoutError::Disconnected) => return Err(RunError::Failed),
    };
    Ok(RunOutput {
        code: status.code(),
        stdout,
    })
}
