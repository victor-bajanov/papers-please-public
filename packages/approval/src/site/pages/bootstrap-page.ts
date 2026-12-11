// SPDX-License-Identifier: BUSL-1.1
/**
 * `/admin/bootstrap` (Q15): the operator pastes the one-time bootstrap key;
 * the first admin is bound to the identity that is signed in here.
 */
import { escapeHtml, htmlResponse } from "../headers";
import { renderLayout } from "./layout";

export interface BootstrapPageInput {
  host: string;
  csrf: string;
  /** Display only: who the first admin will be bound to. */
  email: string | null;
}

export function renderBootstrapPage(p: BootstrapPageInput): string {
  const who = p.email === null ? "the identity you are signed in with" : `<strong>${escapeHtml(p.email)}</strong>`;
  return renderLayout({
    title: "Bootstrap the first admin",
    script: "devices",
    body:
      `<main data-page="bootstrap" data-csrf="${escapeHtml(p.csrf)}">` +
      "<h1>Bootstrap the first admin</h1>" +
      `<p>This makes ${who} the first admin of <strong>${escapeHtml(p.host)}</strong> and starts passkey enrolment. ` +
      "It works only while nobody in this tenant has enrolled.</p>" +
      '<label for="key">Bootstrap key</label>' +
      '<input id="key" type="password" autocomplete="off" maxlength="512">' +
      '<div class="actions"><button class="primary" id="bootstrap-start" type="button">Bootstrap</button></div>' +
      '<p class="status" id="status" role="status"></p>' +
      '<p class="hidden" id="done"><a id="enrol-link" href="/enrol">Continue to passkey enrolment</a></p>' +
      "</main>",
  });
}

export function bootstrapPageResponse(p: BootstrapPageInput): Response {
  return htmlResponse(200, renderBootstrapPage(p));
}
