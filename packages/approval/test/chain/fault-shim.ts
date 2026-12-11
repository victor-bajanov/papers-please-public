// SPDX-License-Identifier: BUSL-1.1
/**
 * Test-only source prepended to every chain Worker's script except the tail
 * Workers (P3-11 review M-2). Local workerd reports an uncaught exception to
 * a tail as an `exceptions` entry, but an unhandled promise rejection not at
 * all; in production both reach Workers Logs. The shim turns each into a
 * console line the tails capture, so the suite's leak scan covers them too:
 *
 *   UNHANDLED <reason, with stack>   for `unhandledrejection`
 *   UNCAUGHT <error, with stack>     for `error`
 *
 * It only observes: it neither handles (no `preventDefault`) nor changes
 * anything the Worker does. Plain JavaScript, valid at the top of an ES
 * module (import declarations may follow it).
 */
export const FAULT_SHIM = `
globalThis.addEventListener("unhandledrejection", (e) => {
  const r = e.reason;
  console.error("UNHANDLED " + String((r && r.stack) || r));
});
globalThis.addEventListener("error", (e) => {
  const r = e.error;
  console.error("UNCAUGHT " + String((r && r.stack) || e.message));
});
`;
