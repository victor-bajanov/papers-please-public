// SPDX-License-Identifier: BUSL-1.1
/**
 * `/enrol` (§5.7): redeems an enrolment or recovery ticket. The ticket
 * travels in the URL fragment (`/enrol#<ticket>`), which the browser never
 * sends; the page script reads it, clears it from the address bar and POSTs
 * it as JSON. This page renders no request-derived value but the host.
 */
import { escapeHtml, htmlResponse } from "../headers";
import { renderLayout } from "./layout";

export interface EnrolPageInput {
  host: string;
  csrf: string;
}

export function renderEnrolPage(p: EnrolPageInput): string {
  return renderLayout({
    title: "Set up a passkey",
    script: "devices",
    body:
      `<main data-page="enrol" data-csrf="${escapeHtml(p.csrf)}">` +
      "<h1>Set up a passkey</h1>" +
      `<p>This registers a passkey for approving requests on <strong>${escapeHtml(p.host)}</strong>. ` +
      "The enrolment link is read from this page and is never sent in a web address.</p>" +
      '<p class="status hidden" id="no-ticket">This page needs the enrolment link an admin gave you. Open that link again.</p>' +
      '<label for="label">Name for this passkey (optional)</label>' +
      '<input id="label" maxlength="64" autocomplete="off">' +
      '<div class="actions"><button class="primary" id="enrol-start" type="button">Create passkey</button></div>' +
      '<p class="status" id="status" role="status"></p>' +
      '<p class="muted hidden" id="existing-hint">Your device may already have a passkey for this site. ' +
      "If so, try approving a request with it. If you have lost every passkey, ask an admin for a recovery ticket.</p>" +
      '<p class="hidden" id="done"><a href="/devices">Continue to your devices</a></p>' +
      "</main>",
  });
}

export function enrolPageResponse(p: EnrolPageInput): Response {
  return htmlResponse(200, renderEnrolPage(p));
}
