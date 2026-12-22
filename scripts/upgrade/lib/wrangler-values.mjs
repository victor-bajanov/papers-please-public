#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
//
// The values the prod vault script (scripts/upgrade/vault-prod.sh) reads from
// a wrangler config: the config on stdin as plain JSON (the caller strips the
// comments), one value per line on stdout, then a line "." that keeps a
// trailing empty value from being stripped by command substitution.
//
// Usage:
//   node wrangler-values.mjs vault <route pattern>
//     containers[0].images.connect.image of the top level and of env.dev
//     (empty when absent); every PASTE_ word in the top level's values and
//     keys (env left out, space separated); 1 when the top level's routes
//     name <route pattern>, else 0; the two Worker names.
//   node wrangler-values.mjs approvals <tenant>
//     The top level's VAPID public key, and <tenant>'s teamDomain and aud.
//
// Exit codes: 0 done, 1 not a config of the shape expected, 2 bad usage.

import { readFileSync } from "node:fs";

function vault(cfg, pattern) {
  if (cfg === null || typeof cfg !== "object") process.exit(1);
  const dev = cfg.env?.dev;
  if (dev === null || typeof dev !== "object") process.exit(1);
  const imageOf = (e) => {
    const v = e.containers?.[0]?.images?.connect?.image ?? "";
    if (typeof v !== "string" || /[\n\r]/.test(v)) process.exit(1);
    return v;
  };
  const nameOf = (e) => (typeof e.name === "string" && /^[a-z0-9-]+$/.test(e.name) ? e.name : process.exit(1));
  const { env, ...top } = cfg;
  const pastes = [...new Set(JSON.stringify(top).match(/PASTE_[A-Za-z0-9_]*/g) ?? [])].sort();
  const routed = Array.isArray(top.routes) && top.routes.some((r) => r !== null && typeof r === "object" && r.pattern === pattern);
  return [imageOf(top), imageOf(dev), pastes.join(" "), routed ? "1" : "0", nameOf(top), nameOf(dev)];
}

function approvals(cfg, tenant) {
  const id = JSON.parse(cfg.vars.TENANTS)[tenant].identity;
  const values = [cfg.vars.VAPID_PUBLIC_KEY, id.teamDomain, id.aud];
  for (const v of values) if (typeof v !== "string" || v.includes("\n")) process.exit(1);
  return values;
}

const [cmd, arg, ...rest] = process.argv.slice(2);
const read = cmd === "vault" ? vault : cmd === "approvals" ? approvals : undefined;
if (read === undefined || !arg || rest.length > 0) {
  process.stderr.write("usage: wrangler-values.mjs vault <route pattern> | approvals <tenant>\n");
  process.exit(2);
}
process.stdout.write([...read(JSON.parse(readFileSync(0, "utf8")), arg), "."].join("\n") + "\n");
