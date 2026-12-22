// SPDX-License-Identifier: BUSL-1.1
//! The agent wire codec (draft-miller-ssh-agent, OpenSSH PROTOCOL.agent) against
//! `testdata/ssh-agent.json`, and its bounds (plan SB28: 262 144 bytes, refused before any
//! allocation).

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

use std::io::{self, Cursor, Read};

use pp_core::b64::decode_b64url;
use pp_ssh::agent::{self, AgentError, MAX_MESSAGE, Message, Reply};
use pp_ssh::binds::Bind;
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = format!("{}/../../testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn b64u(v: &Value) -> Vec<u8> {
    decode_b64url(v.as_str().unwrap()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn frame(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut f = ((body.len() + 1) as u32).to_be_bytes().to_vec();
    f.push(msg_type);
    f.extend_from_slice(body);
    f
}

fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn bind_body(host_key: &[u8], sid: &[u8], sig: &[u8], fwd: u8) -> Vec<u8> {
    let mut b = Vec::new();
    string(&mut b, b"session-bind@openssh.com");
    string(&mut b, host_key);
    string(&mut b, sid);
    string(&mut b, sig);
    b.push(fwd);
    b
}

/// Re-encodes a decoded client message with the matching writer.
fn encode(m: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    match m {
        Message::RequestIdentities => agent::write_request_identities(&mut out).unwrap(),
        Message::SignRequest {
            key_blob,
            data,
            flags,
        } => agent::write_sign_request(&mut out, key_blob, data, *flags).unwrap(),
        Message::SessionBind(b) => agent::write_session_bind(&mut out, b).unwrap(),
        Message::PendingQuery => agent::write_pending_query(&mut out).unwrap(),
        Message::Other(t) => panic!("no writer for type {t}"),
    }
    out
}

fn encode_reply(r: &Reply) -> Vec<u8> {
    let mut out = Vec::new();
    match r {
        Reply::IdentitiesAnswer(keys) => {
            let refs: Vec<(&[u8], &str)> = keys
                .iter()
                .map(|(k, c)| (k.as_slice(), c.as_str()))
                .collect();
            agent::write_identities_answer(&mut out, &refs).unwrap()
        }
        Reply::SignResponse(sig) => agent::write_sign_response(&mut out, sig).unwrap(),
        Reply::Success => agent::write_success(&mut out).unwrap(),
        Reply::Failure => agent::write_failure(&mut out).unwrap(),
        Reply::Pending(answer) => agent::write_pending_answer(&mut out, answer).unwrap(),
        Reply::Other(t) => panic!("no writer for type {t}"),
    }
    out
}

#[test]
fn every_ssh_agent_json_message_decodes_and_re_encodes_byte_for_byte() {
    let v = vectors("ssh-agent.json");
    let msgs = v["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 9);
    for m in msgs {
        let name = m["name"].as_str().unwrap();
        let bytes = unhex(m["hex"].as_str().unwrap());
        let f = &m["fields"];
        if m["direction"] == "client to agent" {
            let mut r = Cursor::new(bytes.clone());
            let msg = agent::read_message(&mut r).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(r.position() as usize, bytes.len(), "{name}");
            match &msg {
                Message::RequestIdentities => {}
                Message::SignRequest {
                    key_blob,
                    data,
                    flags,
                } => {
                    assert_eq!(key_blob, &b64u(&f["publicKey"]), "{name}");
                    assert_eq!(data, &b64u(&f["data"]), "{name}");
                    assert_eq!(u64::from(*flags), f["flags"].as_u64().unwrap(), "{name}");
                }
                Message::SessionBind(b) => {
                    assert_eq!(
                        b,
                        &Bind {
                            host_key: b64u(&f["hostKey"]),
                            session_id: b64u(&f["sessionId"]),
                            signature: b64u(&f["signature"]),
                            forwarding: f["forwarding"].as_bool().unwrap(),
                        },
                        "{name}"
                    );
                }
                Message::PendingQuery | Message::Other(_) => panic!("{name}: {msg:?}"),
            }
            assert_eq!(encode(&msg), bytes, "{name}");
        } else {
            let mut r = Cursor::new(bytes.clone());
            let reply = agent::read_reply(&mut r).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            match &reply {
                Reply::IdentitiesAnswer(keys) => {
                    let want: Vec<(Vec<u8>, String)> = f["keys"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|k| {
                            (
                                b64u(&k["publicKey"]),
                                k["comment"].as_str().unwrap().to_owned(),
                            )
                        })
                        .collect();
                    assert_eq!(keys, &want, "{name}");
                }
                Reply::SignResponse(sig) => assert_eq!(sig, &b64u(&f["signature"]), "{name}"),
                Reply::Success | Reply::Failure => {}
                Reply::Pending(_) | Reply::Other(_) => panic!("{name}: {reply:?}"),
            }
            assert_eq!(encode_reply(&reply), bytes, "{name}");
        }
    }
}

/// A reader that hands out `data`, records the largest buffer it was asked to fill, and fails the
/// test if asked to read beyond `limit` bytes in total.
struct Probe {
    data: Vec<u8>,
    at: usize,
    limit: usize,
    largest_buf: usize,
}

impl Read for Probe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.largest_buf = self.largest_buf.max(buf.len());
        assert!(
            self.at < self.limit || self.at >= self.data.len(),
            "read past the length prefix"
        );
        let n = buf.len().min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

#[test]
fn a_length_over_262144_is_refused_before_the_body_is_read() {
    assert_eq!(MAX_MESSAGE, 262_144);
    for len in [MAX_MESSAGE + 1, u32::MAX] {
        let mut data = len.to_be_bytes().to_vec();
        data.extend_from_slice(&[13; 64]);
        let mut p = Probe {
            data,
            at: 0,
            limit: 4,
            largest_buf: 0,
        };
        assert_eq!(
            agent::read_message(&mut p).unwrap_err(),
            AgentError::TooLong
        );
        assert_eq!(p.at, 4, "nothing past the length was read");
        assert!(AgentError::TooLong.is_fatal());
    }
    // Exactly the cap is read (and is an unknown type here).
    let mut body = vec![99u8];
    body.resize(MAX_MESSAGE as usize, 0);
    let mut data = MAX_MESSAGE.to_be_bytes().to_vec();
    data.extend_from_slice(&body);
    assert_eq!(
        agent::read_message(&mut Cursor::new(data)).unwrap(),
        Message::Other(99)
    );
}

#[test]
fn a_length_over_the_remaining_stream_is_refused_without_allocating_for_it() {
    // The prefix claims the cap; ten bytes follow.
    let mut data = MAX_MESSAGE.to_be_bytes().to_vec();
    data.extend_from_slice(&[13; 10]);
    let mut p = Probe {
        data,
        at: 0,
        limit: usize::MAX,
        largest_buf: 0,
    };
    assert_eq!(
        agent::read_message(&mut p).unwrap_err(),
        AgentError::Truncated
    );
    assert!(
        p.largest_buf <= agent::READ_CHUNK,
        "asked for {} bytes at once",
        p.largest_buf
    );
    const { assert!(agent::READ_CHUNK <= 8192) };
    // A prefix cut short, and a clean end of stream.
    assert_eq!(
        agent::read_message(&mut Cursor::new(vec![0, 0])).unwrap_err(),
        AgentError::Truncated
    );
    assert_eq!(
        agent::read_message(&mut Cursor::new(Vec::new())).unwrap_err(),
        AgentError::Closed
    );
    assert!(AgentError::Truncated.is_fatal());
}

#[test]
fn a_zero_length_message_is_fatal() {
    let err = agent::read_message(&mut Cursor::new(vec![0, 0, 0, 0])).unwrap_err();
    assert_eq!(err, AgentError::Empty);
    assert!(err.is_fatal());
}

#[test]
fn an_unknown_type_or_extension_is_other_and_its_body_is_consumed() {
    let mut stream = frame(17, b"add identity, ignored");
    let mut ext = Vec::new();
    string(&mut ext, b"query");
    stream.extend(frame(27, &ext));
    stream.extend(frame(11, b""));
    let mut r = Cursor::new(stream);
    assert_eq!(agent::read_message(&mut r).unwrap(), Message::Other(17));
    assert_eq!(agent::read_message(&mut r).unwrap(), Message::Other(27));
    assert_eq!(
        agent::read_message(&mut r).unwrap(),
        Message::RequestIdentities
    );
}

#[test]
fn a_malformed_message_is_answered_and_the_stream_goes_on() {
    let key = [7u8; 51];
    let cases: Vec<(Vec<u8>, AgentError)> = vec![
        // Sign request: trailing byte; truncated flags; request identities with a body.
        (
            {
                let mut b = Vec::new();
                string(&mut b, &key);
                string(&mut b, b"data");
                b.extend_from_slice(&[0, 0, 0, 0, 9]);
                frame(13, &b)
            },
            AgentError::Malformed(13),
        ),
        (
            {
                let mut b = Vec::new();
                string(&mut b, &key);
                string(&mut b, b"data");
                b.extend_from_slice(&[0, 0]);
                frame(13, &b)
            },
            AgentError::Malformed(13),
        ),
        (frame(11, b"x"), AgentError::Malformed(11)),
        // An extension whose name is cut short.
        (frame(27, &[0, 0, 0, 9, b'x']), AgentError::Malformed(27)),
        // Session binds: an empty or 129-byte session id, a forwarding byte of 2, a trailing
        // byte, an oversized host key or signature.
        (
            frame(27, &bind_body(&key, b"", b"sig", 0)),
            AgentError::BadSessionBind,
        ),
        (
            frame(27, &bind_body(&key, &[1; 129], b"sig", 0)),
            AgentError::BadSessionBind,
        ),
        (
            frame(27, &bind_body(&key, &[1; 32], b"sig", 2)),
            AgentError::BadSessionBind,
        ),
        (
            frame(27, &{
                let mut b = bind_body(&key, &[1; 32], b"sig", 0);
                b.push(0);
                b
            }),
            AgentError::BadSessionBind,
        ),
        (
            frame(27, &bind_body(&[1; 4097], &[1; 32], b"sig", 0)),
            AgentError::BadSessionBind,
        ),
        (
            frame(27, &bind_body(&key, &[1; 32], &[1; 4097], 0)),
            AgentError::BadSessionBind,
        ),
    ];
    for (bytes, want) in cases {
        let mut stream = bytes;
        stream.extend(frame(11, b""));
        let mut r = Cursor::new(stream);
        let err = agent::read_message(&mut r).unwrap_err();
        assert_eq!(err, want);
        assert!(!err.is_fatal(), "{err:?}");
        assert_eq!(
            agent::read_message(&mut r).unwrap(),
            Message::RequestIdentities
        );
    }
    // At the caps exactly: accepted.
    let ok = frame(27, &bind_body(&[1; 4096], &[1; 128], &[1; 4096], 1));
    assert!(matches!(
        agent::read_message(&mut Cursor::new(ok)).unwrap(),
        Message::SessionBind(Bind {
            forwarding: true,
            ..
        })
    ));
}

#[test]
fn a_reply_over_the_cap_is_not_written() {
    let mut out = Vec::new();
    let big = vec![0u8; MAX_MESSAGE as usize];
    assert!(agent::write_sign_response(&mut out, &big).is_err());
    assert!(out.is_empty(), "nothing written");
}

#[test]
fn debug_text_never_carries_data_messages_or_signatures() {
    use pp_ssh::request::{Detail, Repo, SignRequest};
    use pp_ssh::sshsig::{HashAlg, SignedData};
    let m = b"PLANTEDMARKER".to_vec();
    let bind = Bind {
        host_key: m.clone(),
        session_id: m.clone(),
        signature: m.clone(),
        forwarding: false,
    };
    let login = SignRequest {
        entry_ref: "ssh-key".into(),
        entry_version: None,
        public_key: m.clone(),
        algorithm: "ssh-ed25519".into(),
        data: m.clone(),
        detail: Detail::Login {
            binds: vec![bind.clone()],
        },
    };
    let sshsig = SignRequest {
        detail: Detail::Sshsig {
            message: m.clone(),
            repo: Some(Repo {
                root: "/PLANTEDMARKER".into(),
                origin: Some("PLANTEDMARKER".into()),
            }),
        },
        ..login.clone()
    };
    let texts = [
        format!("{bind:?}"),
        format!("{login:?}"),
        format!("{sshsig:?}"),
        format!(
            "{:?}",
            Message::SignRequest {
                key_blob: m.clone(),
                data: m.clone(),
                flags: 0
            }
        ),
        format!("{:?}", Message::SessionBind(bind.clone())),
        format!("{:?}", Reply::SignResponse(m.clone())),
        format!(
            "{:?}",
            Reply::IdentitiesAnswer(vec![(m.clone(), "PLANTEDMARKER".into())])
        ),
        format!(
            "{:?}",
            SignedData {
                namespace: "git".into(),
                hash_alg: HashAlg::Sha512,
                hash: m.clone(),
            }
        ),
        format!("{:?}", {
            let mut c = pp_ssh::binds::Connection::new();
            c.bind(bind.clone()).unwrap();
            c
        }),
    ];
    let as_bytes = format!("{:?}", m);
    for t in texts {
        assert!(!t.contains("PLANTEDMARKER"), "{t}");
        assert!(!t.contains(&as_bytes[1..as_bytes.len() - 1]), "{t}");
        assert!(t.contains("13"), "lengths are shown: {t}");
    }
}

/// SB28b: `pp ssh-agent pending` asks the agent with its own extension and reads the list back;
/// any other agent answers `FAILURE`. The answer carries the entries this connection may see and
/// the count of the others (P14 review M2), both counts checked before anything is allocated.
#[test]
fn the_pending_query_and_its_answer_round_trip() {
    use pp_ssh::agent::{PENDING_EXTENSION, PendingAnswer, PendingSshsig};
    use pp_ssh::sshsig::HashAlg;
    let mut q = Vec::new();
    agent::write_pending_query(&mut q).unwrap();
    let mut body = Vec::new();
    string(&mut body, PENDING_EXTENSION.as_bytes());
    assert_eq!(q, frame(27, &body));
    assert_eq!(
        agent::read_message(&mut Cursor::new(q)).unwrap(),
        Message::PendingQuery
    );
    // anything after the name: malformed, the frame consumed
    let mut extra = body.clone();
    extra.push(0);
    assert_eq!(
        agent::read_message(&mut Cursor::new(frame(27, &extra))),
        Err(AgentError::Malformed(27))
    );
    let list = vec![
        PendingSshsig {
            namespace: "git".into(),
            hash_alg: HashAlg::Sha512,
            hash: vec![0xab; 64],
            key_fingerprint: "SHA256:".to_owned() + &"A".repeat(43),
            hops: vec!["SHA256:".to_owned() + &"B".repeat(43)],
            age_seconds: 7,
        },
        PendingSshsig {
            namespace: "file".into(),
            hash_alg: HashAlg::Sha256,
            hash: vec![0xcd; 32],
            key_fingerprint: "SHA256:".to_owned() + &"C".repeat(43),
            hops: Vec::new(),
            age_seconds: 0,
        },
    ];
    let answer = PendingAnswer {
        entries: list.clone(),
        others: 3,
    };
    let mut a = Vec::new();
    agent::write_pending_answer(&mut a, &answer).unwrap();
    assert_eq!(a[4], 29, "SSH_AGENT_EXTENSION_RESPONSE");
    // string name ‖ uint32 others ‖ uint32 n ‖ entries
    let at = 5 + 4 + PENDING_EXTENSION.len();
    assert_eq!(a[at..at + 8], [0, 0, 0, 3, 0, 0, 0, 2]);
    assert_eq!(
        agent::read_reply(&mut Cursor::new(a.clone())).unwrap(),
        Reply::Pending(answer.clone())
    );
    // a hash whose length is not its algorithm's, or trailing bytes: malformed
    let mut bad = answer.clone();
    bad.entries[0].hash.pop();
    let mut b = Vec::new();
    agent::write_pending_answer(&mut b, &bad).unwrap();
    assert_eq!(
        agent::read_reply(&mut Cursor::new(b)),
        Err(AgentError::Malformed(29))
    );
    let mut long = a.clone();
    long.push(0);
    let n = u32::from_be_bytes(long[..4].try_into().unwrap()) + 1;
    long[..4].copy_from_slice(&n.to_be_bytes());
    assert_eq!(
        agent::read_reply(&mut Cursor::new(long)),
        Err(AgentError::Malformed(29))
    );
    // either count over 64 is malformed before any entry is read
    for (others, n) in [(65u32, 0u32), (0, 65), (u32::MAX, 0), (0, u32::MAX)] {
        let mut c = body.clone();
        c.extend_from_slice(&others.to_be_bytes());
        c.extend_from_slice(&n.to_be_bytes());
        assert_eq!(
            agent::read_reply(&mut Cursor::new(frame(29, &c))),
            Err(AgentError::Malformed(29)),
            "others {others}, n {n}"
        );
    }
    // an empty list, with and without others
    for others in [0, 64] {
        let empty = PendingAnswer {
            entries: Vec::new(),
            others,
        };
        let mut e = Vec::new();
        agent::write_pending_answer(&mut e, &empty).unwrap();
        assert_eq!(
            agent::read_reply(&mut Cursor::new(e)).unwrap(),
            Reply::Pending(empty)
        );
    }
    let list = answer;
    // Debug shows no hash
    let shown = format!("{:?}", Reply::Pending(list));
    assert!(
        !shown.contains("abab") && !shown.contains("171, 171"),
        "{shown}"
    );
}
