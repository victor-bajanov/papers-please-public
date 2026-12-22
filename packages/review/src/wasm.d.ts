// SPDX-License-Identifier: BUSL-1.1
// A `.wasm` import is a compiled module: wrangler's CompiledWasm rule
// (apps/review/wrangler.jsonc) bundles it as one, and workerd hands the
// importer a `WebAssembly.Module`, never bytes.
declare module "*.wasm" {
  const module: WebAssembly.Module;
  export default module;
}
