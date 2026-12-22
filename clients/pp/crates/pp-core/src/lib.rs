// SPDX-License-Identifier: BUSL-1.1
//! .pp.env parser, core binding, requestDigest, display and action (card C4).
//!
//! Every encoding here reproduces a vector file under `clients/pp/testdata/` (PROTOCOL.md):
//! `envfile` §4, `binding`/`digest`/`wire` §6, `intent` §6.1 (revision 3), `program` §6.3,
//! `quote` §7, `display` §8, `refs` §12 and §14.2, `childenv` §14.1, `point`/`device` the checks of §5 the binding needs.
//! Nothing in this crate prints, logs, reads the environment or touches the network.

#![forbid(unsafe_code)]

pub mod b64;
pub mod binding;
pub mod childenv;
pub mod device;
pub mod digest;
pub mod display;
pub mod envfile;
pub mod hex;
pub mod intent;
pub mod lp;
pub mod point;
pub mod program;
pub mod quote;
pub mod refs;
pub mod wire;
