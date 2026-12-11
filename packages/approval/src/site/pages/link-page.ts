// SPDX-License-Identifier: BUSL-1.1
/**
 * `/link` (§3.3, Q25): the user types the code the model showed them, sees
 * what it links (deployment, quoted principal, session reference, client
 * label) and confirms with a passkey. The details are filled in by the page
 * script with `textContent`, never as HTML.
 */
import { escapeHtml, htmlResponse } from "../headers";
import { renderLayout } from "./layout";

export interface LinkPageInput {
  csrf: string;
}

export function renderLinkPage(p: LinkPageInput): string {
  return renderLayout({
    title: "Link an account",
    script: "devices",
    body:
      `<main data-page="link" data-csrf="${escapeHtml(p.csrf)}">` +
      "<h1>Link an account</h1>" +
      "<p>Enter the eight-character code you were shown. Only link an account you are using right now.</p>" +
      '<label for="code">Code</label>' +
      '<input id="code" maxlength="16" autocomplete="off" autocapitalize="characters" spellcheck="false">' +
      '<div class="actions"><button class="primary" id="link-lookup" type="button">Look up</button></div>' +
      '<div class="panel hidden" id="link-details"><dl class="facts">' +
      '<dt>Service</dt><dd id="link-deployment"></dd>' +
      '<dt>Account</dt><dd class="literal" id="link-principal"></dd>' +
      '<dt>Session</dt><dd class="literal" id="link-session"></dd>' +
      '<dt>Client</dt><dd id="link-client"></dd>' +
      "</dl>" +
      '<div class="actions"><button class="primary" id="link-confirm" type="button">Confirm with passkey</button></div></div>' +
      '<p class="status" id="status" role="status"></p>' +
      "</main>",
  });
}

export function linkPageResponse(p: LinkPageInput): Response {
  return htmlResponse(200, renderLinkPage(p));
}
