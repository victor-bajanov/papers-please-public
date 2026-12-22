// SPDX-License-Identifier: BUSL-1.1
/**
 * Owner views of one approval per request kind, every field fixed, for the
 * approval page tests (card D) and the static renders for visual review.
 * Shapes follow what each producer really sends (plan §1.3): pp's
 * `buildDeviceDisplay`, codemode's Gmail batchDelete inspector with the
 * item-group grammar, codemode's Xero createBatchPayment renderer.
 */
import { groupedItem, SSH_LOGIN_NOT_HOSTBOUND_WARNING, UNMASKED_HEADLINE_SUFFIX, PP_CAPABILITY, PP_DEPLOYMENT, PP_PROVIDER, PP_TARGET_KIND, type Display } from "@papers-please/contract";
import type { ContextState, ScriptState } from "../../src/device/states";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { toView, type StoredApproval } from "../../src/user/approvals";
import type { OwnerApprovalView, OwnerViewEntry } from "../../src/user/create-service";

export const CREATED = Date.UTC(2026, 11, 2, 4, 12, 9);

export function stored(o: Partial<StoredApproval> = {}): StoredApproval {
  return {
    approvalId: "QUJDREVGR0hJSktMTU5PUA",
    approvalRef: "0a1b2c3d4e5f",
    approverUserId: "u-alice",
    idempotencyKey: "1".repeat(64),
    deployment: "example-svc",
    provider: "example",
    capability: "example:things.update",
    category: "write",
    targetKind: "thing",
    targetValue: "thing-1",
    targetKey: "2".repeat(64),
    sessionRef: "0123456789abcdef",
    principal: "example:alice",
    clientLabel: "Claude",
    display: {
      headline: "Update one thing",
      items: ["thing-1: name to Widget", "thing-1: colour to blue"],
      facts: { thing: "thing-1", fields: 2, dryRun: false },
      requestLine: "PATCH /v1/things/thing-1",
      query: "fields=name,colour",
    },
    action: "Update thing-1",
    reason: "You asked me to rename the widget.",
    requestDigest: "3".repeat(64),
    displayDigest: "4".repeat(64),
    tier: 1,
    minTier: 1,
    policyVersion: 1,
    grantSpec: { mode: "once" },
    channel: "push",
    state: "pending",
    createdAt: CREATED,
    expiresAt: CREATED + 600_000,
    decidedAt: null,
    decidedBy: null,
    displaySnapshotDigest: "5".repeat(64),
    notified: 0,
    policy: { limits: { ...DEFAULT_POLICY.limits } },
    ...o,
  } as StoredApproval;
}

export const generic = (o: Partial<StoredApproval> = {}): OwnerApprovalView => toView(stored(o));

const DEVICE_ID = "ppd_xzwN-Mx_7hQMqMo-Ecz6453FlMhVdHwtiT_AJofcius";

export interface PpOptions {
  contextState?: ContextState;
  scriptState?: ScriptState;
  untracked?: string;
  scriptFact?: string;
  labels?: (string | null)[];
  display?: Partial<Display>;
  stored?: Partial<StoredApproval>;
  /** `pp run --no-masking` (#77): the stored flag, and the headline suffix the Display carries for it. */
  masking?: "on" | "off";
}

/** A `pp run` approval: `pnpm exec wrangler deploy` with two secrets, in a repository with untracked files. */
export function pp(o: PpOptions = {}): OwnerApprovalView {
  const contextState = o.contextState ?? "bound";
  const facts: Record<string, string> = {
    directory: "/home/owner/code/papers-please/apps/approvals",
    program: "/opt/homebrew/bin/pnpm",
    device: "owner-mbp (enclave-app-bound)",
    "passed variables": "(none)",
  };
  if (contextState === "none") facts.context = "No repository context";
  else if (contextState === "unavailable") facts.git = "unavailable: git failed";
  else {
    facts["git commit"] = "53360fb9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6";
    facts["git tree"] = "clean";
    facts["git untracked"] =
      o.untracked ??
      (contextState === "unbound-size" ? "2 files (contents not bound: over 32 MiB)" : contextState === "unbound-special" ? "1 file (contents not bound: special or unreadable file)" : "2 files");
  }
  if (o.scriptFact !== undefined) facts["script files"] = o.scriptFact;
  const display: Display = {
    headline: "Run a command with 2 vault secrets on owner-mbp, enclave-app-bound key" + (o.masking === "off" ? UNMASKED_HEADLINE_SUFFIX : ""),
    items: ["CLOUDFLARE_ACCOUNT_ID ← vault://k3j9xq2m4vbrt8wyp6dnhs5lce/account%20id", "CLOUDFLARE_API_TOKEN ← vault://k3j9xq2m4vbrt8wyp6dnhs5lce/credential"],
    requestLine: "pnpm exec wrangler deploy",
    facts,
    ...o.display,
  };
  const labels = o.labels ?? ["Cloudflare deploy token (approvals)", "Cloudflare deploy token (approvals)"];
  const entries: OwnerViewEntry[] = [
    { name: "CLOUDFLARE_ACCOUNT_ID", ref: "k3j9xq2m4vbrt8wyp6dnhs5lce", field: "account id", label: labels[0] ?? null },
    { name: "CLOUDFLARE_API_TOKEN", ref: "k3j9xq2m4vbrt8wyp6dnhs5lce", field: "credential", label: labels[1] ?? null },
  ];
  const view = toView(
    stored({
      deployment: PP_DEPLOYMENT,
      provider: PP_PROVIDER,
      capability: PP_CAPABILITY,
      category: "release",
      targetKind: PP_TARGET_KIND,
      targetValue: DEVICE_ID,
      principal: DEVICE_ID,
      clientLabel: null,
      display,
      action: "Run `pnpm exec` in `approvals` on owner-mbp with CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_API_TOKEN",
      reason: null,
      tier: 2,
      minTier: 2,
      expiresAt: CREATED + 120_000,
      release: { releaseRef: "e".repeat(64), windowMs: 300_000 },
      ...o.stored,
    }),
  );
  return { ...view, device: { contextState, scriptState: o.scriptState ?? "none", masking: o.masking ?? "on", entries } };
}

const SUBJECTS = [
  "Your December digest",
  "Webinar reminder",
  "Last chance: 20% off",
  "New features this week",
  "Your November digest",
  "Webinar: scaling inboxes",
  "Black Friday starts now",
  "Last call for early bird",
  "Product update",
  "We miss you",
  "Your October digest",
  "Survey: two minutes",
  "Holiday hours",
  "Invitation: customer day",
  "Recap of the webinar",
  "Tips for December",
  "Your account summary",
  "Security newsletter",
  "Year in review",
  "Community picks",
  "Release notes 4.2",
  "Office closure",
  "Last digest of the year",
];

function day(i: number): string {
  return new Date(Date.UTC(2026, 11, 1) - i * 86_400_000).toISOString().slice(0, 10);
}

/** codemode's batchDelete item for one message. */
export const mail = (sender: string, subject: string, i = 0): string => groupedItem(sender, `${subject} — ${day(i)}`);

/** The 25-message mockup batch: 23 from one newsletter, one invoice, one client mail, in mailbox order. */
export function mixedSenders(): string[] {
  const news = SUBJECTS.map((s, i) => mail("newsletter@vendor.example", s, i));
  return [...news.slice(0, 3), mail("accounts@acme-hosting.example", "Invoice INV-0042 due", 4), ...news.slice(3, 10), mail("jane@client.example", "Re: scope for January", 5), ...news.slice(10)];
}

export function gmail(items: string[], o: Partial<StoredApproval> = {}): OwnerApprovalView {
  return toView(
    stored({
      deployment: "gmail-ba",
      provider: "gmail",
      capability: "gmail:gmail.users.messages.batchDelete",
      category: "destructive",
      targetKind: "mailbox",
      targetValue: "victor@your-tenant.example",
      principal: "gmail:victor@your-tenant.example",
      display: {
        headline: `Permanently delete ${items.length} Gmail messages (gmail.users.messages.batchDelete)`,
        items,
        requestLine: "POST gmail/v1/users/me/messages/batchDelete",
        facts: { userId: "me", count: items.length },
      },
      action: `Delete ${items.length} messages from the inbox`,
      reason: "Clearing old unstarred mail from the inbox, as you asked.",
      ...o,
    }),
  );
}

export function xero(facts: Display["facts"], o: Partial<StoredApproval> = {}): OwnerApprovalView {
  return toView(
    stored({
      deployment: "xero",
      provider: "xero",
      capability: "xero:xero.accounting.createBatchPayment",
      category: "financial_legal",
      targetKind: "organisation",
      targetValue: "Bajanov Advisory",
      principal: "xero:org-1",
      display: {
        headline: "Confirm Xero financial op (xero.accounting.createBatchPayment)",
        requestLine: "PUT api.xro/2.0/BatchPayments",
        facts,
      },
      action: "Record a batch payment of 3 bills from 090 Business Cheque",
      reason: "Bills are due today; you asked me to pay hosting bills on their due date.",
      tier: 2,
      ...o,
    }),
  );
}

export const XERO_FACTS: Display["facts"] = {
  batches: 1,
  payments: 3,
  total: 1250.5,
  accounts: "090",
  bankAccounts: "062-000 12345678",
  targets: "Invoice INV-0042, Invoice INV-0043, Invoice INV-0044",
};

export const XERO_WARNING_FACTS: Display["facts"] = {
  batches: 1,
  payments: 3,
  total: "not numeric",
  nonPositiveAmounts: 1,
  shape: "payment is not an object",
  unexpectedKeys: "Reference",
  ambiguousKeys: "Amount",
  accounts: "090",
};

/**
 * codemode `batchPaymentFacts` (a94c170 with code-review #4: payeesUnknown
 * ahead of currency), order (d), first 8 (the Display keeps
 * 8 facts): a batch with no warning facts whose invoices were read and are
 * all AUD, two of its payments with an unknown payee. `batches` and
 * `targets` fall outside the window.
 */
export const XERO_PAYMENT_FACTS: Display["facts"] = {
  total: 1550.5,
  payments: 4,
  bankAccounts: "062-000 12345678, GB82 WEST 1234 5698 7654 32, 062-000 87654321",
  payeesUnknown: 2,
  currency: "AUD (from the invoices' currency)",
  date: "2026-12-03",
  reference: "December bills",
  accounts: "090",
};

/**
 * The worst case of order (d), first 8: every warning fact and a non-AUD
 * invoice push `currency`, `payeesUnknown` and the rest out of the window.
 */
export const XERO_PAYMENT_WORST_FACTS: Display["facts"] = {
  total: 1550.5,
  payments: 4,
  bankAccounts: "062-000 12345678",
  nonPositiveAmounts: 1,
  shape: "payment is not an object",
  unexpectedKeys: "Reference",
  ambiguousKeys: "Amount",
  nonAudInvoices: 1,
};

/** The §2.3 items of `XERO_PAYMENT_FACTS`, in request order, each with the account it pays (finding S1). */
export const XERO_PAYMENT_ITEMS: readonly string[] = Object.freeze([
  'Invoice number "INV-0042" · payee "Acme Hosting Pty Ltd" · account "062-000 12345678" · 1250.5 AUD',
  'Invoice id "11111111-0000-4000-8000-000000000001" · payee unknown · account "062-000 12345678" · 100',
  'CreditNote number "CN-7" · payee "Overseas Ltd" · account "GB82 WEST 1234 5698 7654 32" · 200 AUD',
  'no invoice named · payee unknown · account "062-000 87654321" · amount unreadable',
]);

/** The same payments in the legacy form an older codemode writes (no account field). */
export const XERO_PAYMENT_LEGACY_ITEMS: readonly string[] = Object.freeze([
  'Invoice number "INV-0042" · payee "Acme Hosting Pty Ltd" · 1250.5 AUD',
  'Invoice id "11111111-0000-4000-8000-000000000001" · payee unknown · 100',
  'CreditNote number "CN-7" · payee "Overseas Ltd" · 200 AUD',
  "no invoice named · payee unknown · amount unreadable",
]);

/** A batch payment from codemode C2: the new facts and the payment items. */
export function xeroPayment(facts: Display["facts"] = XERO_PAYMENT_FACTS, items: readonly string[] = XERO_PAYMENT_ITEMS, o: Partial<StoredApproval> = {}): OwnerApprovalView {
  const v = xero(facts, o);
  return { ...v, display: { ...v.display, items: [...items] } };
}

/** The hosts of the default site release set (RS-09), in strict byte order. */
export const SITE_HOSTS: readonly string[] = Object.freeze(["accounts.example.com", "example.com", "login.example.com"]);

/**
 * A site release set approval (RS-09, plan RS29) as `toView` builds it from
 * the stored entries: one entry per host, the client's items naming each host
 * in entry order (RS10), a `site` target and a 600 s release window.
 */
export function siteRelease(hosts: readonly string[] = SITE_HOSTS, o: Partial<StoredApproval> = {}, items?: string[]): OwnerApprovalView {
  const site = o.targetValue ?? "example.com";
  const entries = hosts.map((host, i) => (i === 0 ? { host, ref: `signin-${i}`, version: "v-3" } : { host, ref: `signin-${i}` }));
  return toView(
    stored({
      deployment: "browser-test",
      provider: "browser",
      capability: "browser:credentials.release",
      category: "release",
      targetKind: "site",
      targetValue: site,
      display: {
        headline: `Sign in on ${site}`,
        items: items ?? hosts.map((h) => `${h} sign-in`),
        facts: { site },
      },
      action: `Sign in on ${site}`,
      tier: 2,
      minTier: 2,
      release: { releaseRef: "f".repeat(64), windowMs: 600_000 },
      siteEntries: entries,
      ...o,
    }),
  );
}

/**
 * The timed standing offer of a pending tier-2 site release set (#72 SR7, SR10): a provider offer with
 * `releaseSet`, never `anyBody`. The block input for `siteRelease()` on the approval page.
 */
export const SET_STANDING_OFFER = Object.freeze({
  callerKind: "provider" as const,
  ceilings: Object.freeze({ maxDays: 90, minNotify: "history" as const, usesPerHour: 30 }),
  presets: Object.freeze([15, 60, 240, 720, 1440]),
  gitCollected: false,
  anyBody: false,
  releaseSet: true,
});

// ---------------------------------------------------------------------------
// Signing approvals (`pp ssh-agent`, `pp ssh-sign`; plan SB16, P10)

/** Fingerprints in OpenSSH's form (`SHA256:` and 43 base64 characters); fixed, public test values. */
export const SIGN_KEY_FP = `SHA256:${"K".repeat(42)}A`;
export const SIGN_DEST_FP = `SHA256:${"D".repeat(42)}A`;
export const SIGN_HOP_FPS: readonly string[] = Object.freeze([`SHA256:${"H".repeat(42)}A`, `SHA256:${"J".repeat(42)}A`]);
export const SIGN_DIGEST = "6".repeat(64);
export const SIGN_DEVICE = "laptop-name-marker";

export type SignShape = "login" | "forwarded" | "publickey" | "commit" | "tag" | "git-no-repo" | "git-data" | "other" | "hash" | "hash-forwarded";

/** A hash-only SSHSIG's hash (SB28a): SHA-512, 128 lower-case hex digits; public test value. */
export const SIGN_HASH = "0123456789abcdef".repeat(8);
/** `SIGN_HASH` as the contract's `buildSignDisplay` shows it: groups of 8, space separated. */
export const SIGN_HASH_GROUPED = (SIGN_HASH.match(/.{1,8}/g) ?? []).join(" ");
/** The contract's fixed wording of a hash-only request without a session bind (SB28c). */
export const SIGN_NO_BIND = "no session bind (local, or forwarded by a client that does not bind)";

export interface SignOptions {
  keyType?: string;
  user?: string;
  repo?: { root: string; origin?: string };
  author?: string;
  firstLine?: string;
  tagName?: string;
  namespace?: string;
  /** The vault title bound to (entryRef, fingerprint) (plan 2026-12-18 ssh key title): `signRequest.keyLabel` and in the Display's `key` fact. */
  keyLabel?: string;
  /** The `key` fact as the contract writes it for `keyLabel`; default `<fp> (Ed25519), vault title '<keyLabel>'` (right for a bare-safe title). */
  keyFact?: string;
  stored?: Partial<StoredApproval>;
}

/**
 * A signing approval as `createSignApproval` stores it and `toView` shows
 * it: the SB16 mapping, the stored facts (`sign`) and a Display shaped as
 * the contract's `buildSignDisplay` builds it (written out here: that
 * function takes only facts its own checker returned). Never data, a
 * message or a signature.
 */
export function sshSign(shape: SignShape = "login", o: SignOptions = {}): OwnerApprovalView {
  const key = { fingerprint: SIGN_KEY_FP, type: o.keyType ?? "ssh-ed25519" };
  const base = { entryRef: "ssh-key-ref", entryVersion: "v2", publicKey: "AAAAC3NzaC1lZDI1NTE5", key, algorithm: key.type, ...(o.keyLabel !== undefined ? { keyLabel: o.keyLabel } : {}) };
  const destination = { fingerprint: SIGN_DEST_FP, type: "ssh-ed25519" };
  let signRequest: NonNullable<StoredApproval["signRequest"]>;
  let action: string;
  const keyFact = o.keyLabel === undefined ? `${SIGN_KEY_FP} (Ed25519)` : (o.keyFact ?? `${SIGN_KEY_FP} (Ed25519), vault title '${o.keyLabel}'`);
  const facts: Record<string, string> = { key: keyFact, "vault entry": "ssh-key-ref @v2", device: `${SIGN_DEVICE} (enclave-app-bound)` };
  const items: string[] = [];
  if (shape === "login" || shape === "forwarded" || shape === "publickey") {
    const hops = shape === "forwarded" ? SIGN_HOP_FPS.map((fingerprint) => ({ fingerprint, type: "ssh-ed25519" })) : [];
    const method = shape === "publickey" ? "publickey" : "publickey-hostbound-v00@openssh.com";
    signRequest = { ...base, purpose: "login", login: { user: o.user ?? "git", method, destination, hops, forwarded: hops.length > 0 } };
    action = `Sign ${hops.length > 0 ? "a forwarded" : "an"} SSH login to ${SIGN_DEST_FP} on ${SIGN_DEVICE}`;
    for (const h of hops) items.push(`via ${h.fingerprint} (Ed25519)`);
    items.push(`to ${SIGN_DEST_FP} (Ed25519)`);
    Object.assign(facts, { user: o.user ?? "git", destination: `${SIGN_DEST_FP} (Ed25519)`, forwarded: hops.length === 0 ? "no" : `yes, through ${hops.length} hops`, algorithm: key.type });
    // a plain publickey login carries the contract's warning first (sec-final M1)
    if (method === "publickey") {
      const rest = { ...facts };
      for (const k of Object.keys(facts)) delete facts[k];
      Object.assign(facts, { warning: SSH_LOGIN_NOT_HOSTBOUND_WARNING, ...rest });
    }
  } else if (shape === "hash" || shape === "hash-forwarded") {
    // SB28a: the agent socket's SSHSIG, known only by its hash; the Display as the contract builds it
    const namespace = o.namespace ?? "git";
    const hops = shape === "hash-forwarded" ? SIGN_HOP_FPS.map((fingerprint) => ({ fingerprint, type: "ssh-ed25519" })) : [];
    signRequest = { ...base, purpose: "sshsig", sshsig: { hashOnly: true, namespace, hashAlgorithm: "sha512", hash: SIGN_HASH, hops, forwarded: hops.length > 0 } } as NonNullable<StoredApproval["signRequest"]>;
    const data = namespace === "git" ? "git data" : `\`${namespace}\` data`;
    const what = hops.length > 0 ? `forwarded ${data}, known only by its hash,` : `${data}, known only by its hash, no session bind,`;
    action = `Sign ${what} on ${SIGN_DEVICE}`;
    for (const h of hops) items.push(`via ${h.fingerprint} (Ed25519)`);
    const warning = "Only the hash of what will be signed is known. If you did not start this or do not recognise it, do not approve.";
    const rest = { ...facts };
    for (const k of Object.keys(facts)) delete facts[k];
    Object.assign(facts, { warning, ...rest, namespace, "hash algorithm": "sha512", hash: SIGN_HASH_GROUPED, forwarded: hops.length === 0 ? SIGN_NO_BIND : `yes, through ${hops.length} hops` });
  } else {
    const namespace = shape === "other" ? (o.namespace ?? "file") : "git";
    const repo = shape === "commit" || shape === "tag" || shape === "git-data" ? (o.repo ?? { root: "/home/owner/code/papers-please", origin: "git@github.com:example/papers-please.git" }) : undefined;
    const git =
      shape === "commit"
        ? { kind: "commit" as const, author: o.author ?? "Author Name <author@example.invalid>", firstLine: o.firstLine ?? "Fix the approval page", parents: ["a".repeat(40), "b".repeat(40)] }
        : shape === "tag"
          ? { kind: "tag" as const, tagName: o.tagName ?? "v1.2.3", object: "c".repeat(40) }
          : shape === "git-no-repo"
            ? { kind: "commit" as const, author: "A <a@example.invalid>", firstLine: "no repo", parents: [] }
            : null;
    signRequest = { ...base, purpose: "sshsig", sshsig: { namespace, hashAlgorithm: "sha512", messageDigest: SIGN_DIGEST, ...(repo !== undefined ? { repo } : {}), git } };
    const what = namespace !== "git" ? `\`${namespace}\` data` : git?.kind === "commit" ? "a git commit" : git?.kind === "tag" ? "a git tag" : "git data";
    action = `Sign ${what} on ${SIGN_DEVICE}`;
    Object.assign(facts, { namespace, "message SHA-256": SIGN_DIGEST });
    if (repo !== undefined) facts["repository (reported by the device)"] = repo.root;
  }
  const v: OwnerApprovalView = toView(
    stored({
      deployment: PP_DEPLOYMENT,
      provider: PP_PROVIDER,
      capability: "pp:ssh-sign",
      category: null,
      targetKind: "ssh-sign",
      targetValue: SIGN_KEY_FP,
      principal: `ppd_${"Q".repeat(42)}A`,
      clientLabel: null,
      reason: null,
      display: { headline: `${action.replace(/ on .*$/, "")} with an Ed25519 key on ${SIGN_DEVICE}, enclave-app-bound key`, items, facts },
      action,
      tier: 2,
      minTier: 2,
      signRequest,
      ...o.stored,
    } as Partial<StoredApproval>),
  );
  return v;
}

// ---------------------------------------------------------------------------
// Script review (card UI; spec §2.3, SR-D23): one owner view per box state

/** Base64url (unpadded) of a string's UTF-8, as the review stores paths (SR-D7). */
export function b64u(s: string | Uint8Array): string {
  const bytes = typeof s === "string" ? new TextEncoder().encode(s) : s;
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export const REVIEW_INTENT = "Deploy the approvals worker to production.";
export const REVIEW_DESCRIPTION = "Runs deploy.sh, which builds the worker and runs wrangler deploy.";
export const REVIEW_SCRIPT = "#!/bin/sh\n# deploy the worker\nset -e\n    pnpm build\nwrangler deploy\n";
export const REVIEW_HELPER = "import os\nprint(os.environ['HOME'])\n";

/** A finished `matches` review of a pp request running `deploy.sh` (which imports `helper.py`), every text retained. */
export function reviewView(o: Partial<NonNullable<OwnerApprovalView["review"]>> = {}): NonNullable<OwnerApprovalView["review"]> {
  return {
    state: "done",
    result: "matches",
    reviewing: false,
    why: null,
    dangerous: false,
    reasonCodes: [],
    description: REVIEW_DESCRIPTION,
    reasons: [],
    remoteSeen: [],
    model: "test-model",
    promptVersion: "rv1",
    cacheHit: false,
    files: [
      { path: b64u("/home/owner/code/deploy.sh"), real: b64u("/home/owner/code/deploy.sh"), role: "program", size: String(REVIEW_SCRIPT.length), x: true, kind: "text", binding: "content", sha256: "a".repeat(64) },
      { path: b64u("/home/owner/code/helper.py"), real: b64u("/home/owner/code/helper.py"), role: "import", size: String(REVIEW_HELPER.length), x: false, kind: "text", binding: "content", sha256: "b".repeat(64) },
      { path: b64u("/usr/bin/env"), real: b64u("/usr/bin/env"), role: "argument", size: "43008", x: true, kind: "binary", binding: "over" },
    ],
    inline: [],
    unresolved: [],
    remote: [],
    contents: [
      { idx: 0, content: new TextEncoder().encode(REVIEW_SCRIPT) },
      { idx: 1, content: new TextEncoder().encode(REVIEW_HELPER) },
    ],
    sawEverything: true,
    purged: false,
    ...o,
  };
}

/** A pp approval carrying `review` and the intent as its reason (SR-D2). */
export function reviewed(o: Partial<NonNullable<OwnerApprovalView["review"]>> = {}, s: Partial<StoredApproval> = {}): OwnerApprovalView {
  return { ...pp({ stored: { reason: REVIEW_INTENT, ...s } }), review: reviewView(o) };
}

/** The review box states of spec §2.3 (plus the reviewing state of SR-D23). */
export const REVIEW_STATES = {
  green: () => reviewed(),
  incomplete: () =>
    reviewed({ result: "incomplete", reasonCodes: ["undisclosed-action"], reasons: [{ code: "undisclosed-action", text: "It also uploads ~/.ssh to a remote host." }] }),
  contradicts: () => reviewed({ result: "contradicts", reasons: [] }),
  /** A match that releases a secret nothing reads: the amber caution box. */
  caution: () =>
    reviewed({ result: "matches", reasonCodes: ["unused-secret"], reasons: [{ code: "unused-secret", text: "Releases DEV_SECRET, which the script never reads." }] }),
  dangerous: () =>
    reviewed({ result: "matches", dangerous: true, reasonCodes: ["destruction"], reasons: [{ code: "destruction", text: "Deletes the production database." }] }),
  reviewing: () => reviewed({ state: "reviewing", reviewing: true, result: "not-reviewed", description: null, model: null, promptVersion: null, cacheHit: null }),
  grey: () => reviewed({ state: "out-of-scope", result: "out-of-scope", description: null, model: null, promptVersion: null, cacheHit: null, files: [], contents: [] }),
  amber: (why: NonNullable<NonNullable<OwnerApprovalView["review"]>["why"]>) =>
    reviewed({ state: "done", result: "not-reviewed", why, description: null, model: null, promptVersion: null, cacheHit: null }),
};

/** A review 30 days on (SR-D39): text, contents, reasons, lists and paths gone; the intent (the reason) nulled. */
export function purgedReview(o: Partial<NonNullable<OwnerApprovalView["review"]>> = {}): OwnerApprovalView {
  const base = reviewView();
  return reviewed(
    {
      result: "incomplete",
      reasonCodes: ["undisclosed-action"],
      description: null,
      reasons: null,
      remoteSeen: null,
      unresolved: null,
      remote: null,
      contents: [],
      files: base.files.map((f) => ({ ...f, path: null, real: null })),
      purged: true,
      ...o,
    },
    { reason: null, state: "approved", decidedAt: CREATED + 60_000, decidedBy: { issuer: "https://idp.example", subject: "alice", credentialRef: "Q3JlZGVudGlhbFJlZg" } } as Partial<StoredApproval>,
  );
}
