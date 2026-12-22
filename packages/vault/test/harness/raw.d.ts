// SPDX-License-Identifier: BUSL-1.1
// Vite's `?raw` imports (a file's text): the OpenSSH known-answer vectors
// (test/fixtures/openssh) and any test that reads a config file's text.
// Declared with the harness, so every test tree typechecks.
declare module "*?raw" {
  const text: string;
  export default text;
}
