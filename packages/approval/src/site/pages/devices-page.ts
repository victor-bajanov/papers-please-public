// SPDX-License-Identifier: BUSL-1.1
/**
 * `/devices` (§2.3, §5.6, §5.7, §5.13): the user's passkeys, push
 * subscriptions and `pp` devices. Each passkey shows its label, AAGUID
 * (unattested, display only), backup flags, creation, last use and
 * suspension; each subscription its user agent label, last successful push
 * and failure count. Every value is escaped.
 *
 * The pp section (P4B-12, D18, D19, PROTOCOL §13.3 ship condition): the
 * tenant's server key fingerprint in a fixed line, the enrol-by-code form
 * (its details stay empty until the page script's lookup fills them, so
 * nothing of a pending enrolment is rendered here), and the user's devices
 * with name, self-reported assurance, platform, fingerprint, enrolment,
 * expiry, allow-list and status. Every string that came from a device
 * (name, assurance, platform, fingerprint, refs) is cleaned of controls and
 * bidi characters (`cleanDialogText`) and escaped; the name sits in its own
 * bidi isolate. A device whose record no longer parses (`"unknown"`
 * assurance or platform) is inactive: it keeps its revoke control and gets
 * no allow-list editor (P4B-07 note 13). Revoked rows are never deleted, so
 * at most `REVOKED_SHOWN` of them are rendered (P4B-07 note 9).
 */
import type { CredentialView } from "../../user/credentials";
import type { DeviceSummary } from "../../user/devices";
import type { SubscriptionSummary } from "../../user/subscriptions";
import { escapeHtml, htmlResponse } from "../headers";
import { text } from "./approval-page";
import { renderLayout } from "./layout";

export interface DevicesPageInput {
  csrf: string;
  credentials: CredentialView[];
  subscriptions: SubscriptionSummary[];
  /** The VAPID public key when push is configured; null hides "subscribe". */
  vapidPublicKey: string | null;
  /** The user's pp devices (`listOwnDevices`). */
  ppDevices: readonly DeviceSummary[];
  /** PROTOCOL §5 fingerprint of the tenant's release key; null when the tenant serves no pp (hides the enrol form). */
  serverKeyFingerprint: string | null;
  /** The time the list was read, for "expired". */
  now: number;
}

/** The most revoked pp devices the page renders (most recently revoked first). */
export const REVOKED_SHOWN = 20;

const ZERO_AAGUID = "00000000-0000-0000-0000-000000000000";

/** `YYYY-MM-DD HH:MM UTC`, or "never". */
export function formatMinute(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return "never";
  return `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** What the backup flags say, in words (§5.7). */
export function backupText(c: Pick<CredentialView, "backupEligible" | "backupState">): string {
  if (!c.backupEligible) return "Device-bound (does not sync)";
  return c.backupState ? "Synced passkey (backed up)" : "Can sync (not backed up yet)";
}

function authenticatorText(aaguid: string): string {
  return aaguid === ZERO_AAGUID ? "Unknown authenticator" : `Authenticator ${aaguid}`;
}

function credentialItem(c: CredentialView): string {
  const suspended = c.suspendedAt !== null;
  return (
    "<li>" +
    `<strong>${escapeHtml(c.label)}</strong>${suspended ? ' <span class="status error">Suspended</span>' : ""}` +
    '<dl class="facts">' +
    `<dt>Kind</dt><dd>${escapeHtml(backupText(c))}</dd>` +
    `<dt>Model</dt><dd>${escapeHtml(authenticatorText(c.aaguid))}</dd>` +
    `<dt>Added</dt><dd>${escapeHtml(formatMinute(c.createdAt))}</dd>` +
    `<dt>Last used</dt><dd>${escapeHtml(formatMinute(c.lastUsedAt))}</dd>` +
    (suspended ? `<dt>Suspended</dt><dd>${escapeHtml(formatMinute(c.suspendedAt))}</dd>` : "") +
    "</dl>" +
    `<div class="actions"><button class="danger" type="button" data-remove-credential="${escapeHtml(c.credentialId)}">Remove</button></div>` +
    "</li>"
  );
}

function subscriptionItem(s: SubscriptionSummary): string {
  return (
    "<li>" +
    `<strong>${escapeHtml(s.userAgentLabel || "Unknown device")}</strong>` +
    '<dl class="facts">' +
    `<dt>Added</dt><dd>${escapeHtml(formatMinute(s.createdAt))}</dd>` +
    `<dt>Last delivered</dt><dd>${escapeHtml(formatMinute(s.lastOkAt))}</dd>` +
    `<dt>Failures</dt><dd>${escapeHtml(String(s.failures))}</dd>` +
    "</dl>" +
    `<div class="actions"><button type="button" data-unsubscribe="${escapeHtml(s.endpointHash)}">Stop notifications</button></div>` +
    "</li>"
  );
}

function ppStatus(d: DeviceSummary, now: number): string {
  if (d.revokedAt !== null) return `<span class="status error">Revoked ${escapeHtml(formatMinute(d.revokedAt))}</span>`;
  if (d.active) return '<span class="status">Active</span>';
  if (d.expiresAt !== null && d.expiresAt <= now && d.assurance !== "unknown" && d.platform !== "unknown") return '<span class="status error">Expired</span>';
  return '<span class="status error">Inactive (its record cannot be read)</span>';
}

function allowedText(refs: readonly string[]): string {
  if (refs.length === 0) return "Nothing yet: list the entries it may ask for";
  if (refs.length === 1 && refs[0] === "*") return "Every entry (*)";
  return refs.map((r) => `<code class="literal">${text(r)}</code>`).join(", ");
}

function ppDeviceItem(d: DeviceSummary, now: number): string {
  const id = escapeHtml(d.deviceId);
  const editor = d.active
    ? `<input data-allow-input aria-label="Entries this device may ask for" maxlength="12000" autocomplete="off" spellcheck="false" value="${text(d.allowedRefs.join(" "))}">` +
      `<button type="button" data-allow-device="${id}">Save allow-list with your passkey</button>`
    : "";
  const revoke = d.revokedAt === null ? `<button class="danger" type="button" data-revoke-device="${id}">Revoke</button>` : "";
  return (
    "<li data-pp-device>" +
    `<strong><bdi>${text(d.name)}</bdi></strong> ${ppStatus(d, now)}` +
    '<dl class="facts">' +
    `<dt>Key protection</dt><dd>${text(d.assurance)} (self-reported, not attested)</dd>` +
    `<dt>Platform</dt><dd>${text(d.platform)}</dd>` +
    `<dt>Fingerprint</dt><dd><code class="literal">${text(d.fingerprint)}</code></dd>` +
    `<dt>Enrolled</dt><dd>${escapeHtml(formatMinute(d.enrolledAt))}</dd>` +
    `<dt>Expires</dt><dd>${d.expiresAt === null ? "Never" : escapeHtml(formatMinute(d.expiresAt))}</dd>` +
    `<dt>May ask for</dt><dd>${allowedText(d.allowedRefs)}</dd>` +
    "</dl>" +
    (editor + revoke === "" ? "" : `<div class="actions">${editor}${revoke}</div>`) +
    "</li>"
  );
}

const PP_ENROL_FORM =
  '<label for="pp-code">Code from <code>pp enrol</code></label>' +
  '<input id="pp-code" maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false">' +
  '<div class="actions"><button id="pp-lookup" type="button">Look up the code</button></div>' +
  '<div id="pp-details" class="hidden">' +
  '<dl class="facts">' +
  '<dt>Name</dt><dd><bdi id="pp-name"></bdi></dd>' +
  '<dt>Platform</dt><dd><span id="pp-platform"></span></dd>' +
  '<dt>Key protection</dt><dd><span id="pp-assurance"></span> (self-reported, not attested)</dd>' +
  '<dt>Fingerprint</dt><dd><code class="literal" id="pp-fingerprint"></code></dd>' +
  '<dt>Server key</dt><dd><code class="literal" id="pp-server-key"></code></dd>' +
  "</dl>" +
  '<p class="muted">Enrol only if the name and fingerprint are what <code>pp enrol</code> printed on your device.</p>' +
  '<label for="pp-allow">Entries it may ask for: refs separated by spaces, or * for every entry (empty: none yet)</label>' +
  '<textarea id="pp-allow" maxlength="12000" autocomplete="off" spellcheck="false"></textarea>' +
  '<label for="pp-expiry">Expires</label>' +
  '<select id="pp-expiry"><option value="none">Never</option><option value="30">After 30 days</option><option value="90">After 90 days</option><option value="365">After 365 days</option></select>' +
  '<div class="actions"><button class="primary" id="pp-confirm" type="button">Enrol with your passkey</button></div>' +
  "</div>";

function ppSection(p: DevicesPageInput): string {
  const live = p.ppDevices.filter((d) => d.revokedAt === null);
  const revoked = p.ppDevices.filter((d) => d.revokedAt !== null).sort((a, b) => (b.revokedAt ?? 0) - (a.revokedAt ?? 0));
  const items = [...live, ...revoked.slice(0, REVOKED_SHOWN)];
  const hidden = revoked.length - Math.min(revoked.length, REVOKED_SHOWN);
  return (
    "<h2>pp devices</h2>" +
    (p.serverKeyFingerprint !== null
      ? `<p>Server key <code>${escapeHtml(p.serverKeyFingerprint)}</code>: compare with what <code>pp enrol</code> printed.</p>` + PP_ENROL_FORM
      : '<p class="muted">This site does not take pp devices right now.</p>') +
    (items.length === 0 ? '<p class="muted">No pp devices.</p>' : `<ul class="plain">${items.map((d) => ppDeviceItem(d, p.now)).join("")}</ul>`) +
    (hidden > 0 ? `<p class="muted">${hidden} older revoked devices are not shown.</p>` : "")
  );
}

export function renderDevicesPage(p: DevicesPageInput): string {
  const usable = p.credentials.filter((c) => c.suspendedAt === null).length;
  const deviceBound = p.credentials.some((c) => c.suspendedAt === null && !c.backupEligible);
  const vapid = p.vapidPublicKey === null ? "" : ` data-vapid-key="${escapeHtml(p.vapidPublicKey)}"`;
  return renderLayout({
    title: "Your devices",
    script: "devices",
    body:
      `<main data-page="devices" data-csrf="${escapeHtml(p.csrf)}"${vapid}>` +
      "<h1>Your devices</h1>" +
      "<h2>Passkeys</h2>" +
      (p.credentials.length === 0 ? '<p class="muted">No passkeys.</p>' : `<ul class="plain">${p.credentials.map(credentialItem).join("")}</ul>`) +
      (deviceBound
        ? ""
        : '<p class="muted">None of your passkeys is device-bound. A hardware security key or a platform passkey outside a password manager is recommended.</p>') +
      (usable > 0
        ? '<label for="label">Name for a new passkey (optional)</label><input id="label" maxlength="64" autocomplete="off">' +
          '<div class="actions"><button class="primary" id="add-passkey" type="button">Add a passkey</button></div>'
        : '<p class="muted">You have no usable passkey. Ask an admin for a recovery ticket.</p>') +
      "<h2>Notifications</h2>" +
      (p.subscriptions.length === 0
        ? '<p class="muted">No device receives notifications.</p>'
        : `<ul class="plain">${p.subscriptions.map(subscriptionItem).join("")}</ul>`) +
      (p.vapidPublicKey === null
        ? '<p class="muted">Notifications are not available right now.</p>'
        : '<div class="actions"><button id="subscribe" type="button">Notify this device</button></div>') +
      ppSection(p) +
      '<p class="status" id="status" role="status"></p>' +
      '<p><a href="/link">Link an account</a></p>' +
      "</main>",
  });
}

export function devicesPageResponse(p: DevicesPageInput): Response {
  return htmlResponse(200, renderDevicesPage(p));
}
