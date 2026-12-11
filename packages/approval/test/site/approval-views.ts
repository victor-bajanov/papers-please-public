// SPDX-License-Identifier: BUSL-1.1
/**
 * Owner views of one approval per request kind, every field fixed, for the
 * approval page tests (card D) and the static renders for visual review.
 * Shapes follow what each producer really sends (plan §1.3): pp's
 * `buildDeviceDisplay`, codemode's Gmail batchDelete inspector with the
 * item-group grammar, codemode's Xero createBatchPayment renderer.
 */
import { groupedItem, PP_CAPABILITY, PP_DEPLOYMENT, PP_PROVIDER, PP_TARGET_KIND, type Display } from "@papers-please/contract";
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
    headline: "Run a command with 2 vault secrets on owner-mbp, enclave-app-bound key",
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
  return { ...view, device: { contextState, scriptState: o.scriptState ?? "none", entries } };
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
