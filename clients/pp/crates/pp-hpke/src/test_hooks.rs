// SPDX-License-Identifier: BUSL-1.1
//! Per-thread counters that let the unit tests observe opens and the wiping of values.
//! Compiled only under `cfg(test)`.

use std::cell::Cell;

thread_local! {
    static OPENS: Cell<usize> = const { Cell::new(0) };
    static CREATED: Cell<usize> = const { Cell::new(0) };
    static WIPED: Cell<usize> = const { Cell::new(0) };
    static DIRTY: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn reset() {
    OPENS.with(|c| c.set(0));
    CREATED.with(|c| c.set(0));
    WIPED.with(|c| c.set(0));
    DIRTY.with(|c| c.set(0));
}

pub(crate) fn open_attempted() {
    OPENS.with(|c| c.set(c.get() + 1));
}

pub(crate) fn value_created() {
    CREATED.with(|c| c.set(c.get() + 1));
}

/// Called from `SecretValue::drop` after the wipe, with whether every byte was then zero.
/// Only an all-zero buffer counts as wiped.
pub(crate) fn value_dropped(all_zero: bool) {
    let counter = if all_zero { &WIPED } else { &DIRTY };
    counter.with(|c| c.set(c.get() + 1));
}

pub(crate) fn opens() -> usize {
    OPENS.with(Cell::get)
}

pub(crate) fn values_created() -> usize {
    CREATED.with(Cell::get)
}

pub(crate) fn values_wiped() -> usize {
    WIPED.with(Cell::get)
}

pub(crate) fn values_dropped_dirty() -> usize {
    DIRTY.with(Cell::get)
}
