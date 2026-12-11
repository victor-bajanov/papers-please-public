// SPDX-License-Identifier: BUSL-1.1
/**
 * The Xero batch-payment item grammar (plan 2026-12-03 §2.3, with the account
 * field of finding S1). codemode writes one Display item per payment, in
 * request order:
 *
 *     ITEM    = TARGET " · " PAYEE " · " ACCOUNT " · " AMOUNT
 *     TARGET  = KIND " " ("id" | "number") " " QSTR  |  "no invoice named"
 *     KIND    = "Invoice" | "CreditNote" | "Prepayment" | "Overpayment"
 *     PAYEE   = "payee " QSTR  |  "payee unknown"
 *     ACCOUNT = "account " QSTR  |  "no account named"  |  "account unreadable"  |  "account too long"
 *     AMOUNT  = NUM [" " CUR]  |  "amount unreadable"
 *
 * ACCOUNT is the payment's own `BankAccountNumber`, the account Xero pays. An
 * older codemode writes the legacy form without it (`TARGET · PAYEE ·
 * AMOUNT`); the page still parses that, with `account` null.
 *
 * QSTR is a JSON string, so a payee, account or invoice number can never
 * close its own field, add a separator, or pose as "payee unknown" or one of
 * the account constants. The page parses with one anchored regex per form,
 * then `JSON.parse`s each QSTR. Parsing a request's items is all or nothing
 * (`parsePaymentItems`): if any item fails, or the items mix the two forms,
 * the page shows every item as a literal row. The shared vectors in
 * `test/fixtures/xero-payment-item-vectors.json` pin this parser and
 * codemode's writer to the same grammar.
 */

export type PaymentTargetKind = "Invoice" | "CreditNote" | "Prepayment" | "Overpayment";

/**
 * The account a payment pays: a QSTR (`named`), or one of codemode's three
 * constants: none named, a value it could not read (not a string, or the key
 * spelt twice), or a value too long to show whole (never cut, so differing
 * digits cannot hide behind a cut).
 */
export type PaymentAccount = { kind: "named"; number: string } | { kind: "none" } | { kind: "unreadable" } | { kind: "tooLong" };

export interface PaymentItemParts {
  /** null: "no invoice named". */
  target: { kind: PaymentTargetKind; by: "id" | "number"; ref: string } | null;
  /** null: "payee unknown". */
  payee: string | null;
  /** null: the legacy form, which names no account. */
  account: PaymentAccount | null;
  /** null: "amount unreadable". */
  amount: number | null;
  /** Three capitals, or null when the item names none. */
  currency: string | null;
}

const QSTR = String.raw`"(?:[^"\\]|\\["\\/bfnrtu])*"`;
const NUM = String.raw`-?(?:0|[1-9]\d*)(?:\.\d+)?(?:e[+-]\d+)?`;
const SEP = " · ";
const TARGET = `(?:(?<kind>Invoice|CreditNote|Prepayment|Overpayment) (?<by>id|number) (?<ref>${QSTR})|no invoice named)`;
const PAYEE = `(?:payee (?<payee>${QSTR})|payee unknown)`;
const ACCOUNT = `(?:account (?<account>${QSTR})|(?<accountWord>no account named|account unreadable|account too long))`;
const AMOUNT = `(?:(?<num>${NUM})(?: (?<cur>[A-Z]{3}))?|amount unreadable)`;
const ITEM = new RegExp(`^${TARGET}${SEP}${PAYEE}${SEP}${ACCOUNT}${SEP}${AMOUNT}$`);
const LEGACY_ITEM = new RegExp(`^${TARGET}${SEP}${PAYEE}${SEP}${AMOUNT}$`);

const ACCOUNT_WORDS: Readonly<Record<string, PaymentAccount>> = Object.freeze({
  "no account named": Object.freeze({ kind: "none" }),
  "account unreadable": Object.freeze({ kind: "unreadable" }),
  "account too long": Object.freeze({ kind: "tooLong" }),
});

/** A QSTR's string, or undefined when it is not valid JSON or not a string. */
function unquote(q: string): string | undefined {
  try {
    const v: unknown = JSON.parse(q);
    return typeof v === "string" ? v : undefined;
  } catch {
    return undefined;
  }
}

/** One item's parts, or null when it is in neither form. */
export function parsePaymentItem(item: string): PaymentItemParts | null {
  if (typeof item !== "string") return null;
  const m = ITEM.exec(item) ?? LEGACY_ITEM.exec(item);
  const g = m?.groups;
  if (g === undefined) return null;
  let target: PaymentItemParts["target"] = null;
  if (g.kind !== undefined) {
    const ref = unquote(g.ref!);
    if (ref === undefined) return null;
    target = { kind: g.kind as PaymentTargetKind, by: g.by as "id" | "number", ref };
  }
  let payee: string | null = null;
  if (g.payee !== undefined) {
    const p = unquote(g.payee);
    if (p === undefined) return null;
    payee = p;
  }
  let account: PaymentAccount | null = null;
  if (g.account !== undefined) {
    const n = unquote(g.account);
    if (n === undefined) return null;
    account = { kind: "named", number: n };
  } else if (g.accountWord !== undefined) {
    account = { ...ACCOUNT_WORDS[g.accountWord]! } as PaymentAccount;
  }
  let amount: number | null = null;
  if (g.num !== undefined) {
    amount = Number(g.num);
    if (!Number.isFinite(amount)) return null;
  }
  return { target, payee, account, amount, currency: g.cur ?? null };
}

/**
 * Every item's parts in order, or null when any item fails or the items mix
 * the account form and the legacy form (all or nothing).
 */
export function parsePaymentItems(items: readonly string[]): PaymentItemParts[] | null {
  const out: PaymentItemParts[] = [];
  for (const i of items) {
    const p = parsePaymentItem(i);
    if (p === null) return null;
    if (out.length > 0 && (out[0]!.account === null) !== (p.account === null)) return null;
    out.push(p);
  }
  return out;
}
