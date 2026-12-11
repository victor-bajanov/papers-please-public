// SPDX-License-Identifier: BUSL-1.1
/**
 * The fixed "not enrolled" 403 (§2.3, router step 8): an identity the
 * tenant's directory does not know reaches only the routes marked
 * `allowUnlinked`; everywhere else it gets this page. Nothing of the request
 * is rendered.
 */
import { htmlResponse } from "../headers";
import { renderLayout } from "./layout";

export function notEnrolledPage(): Response {
  return htmlResponse(
    403,
    renderLayout({
      title: "Not enrolled",
      body: "<main><h1>You are not enrolled in this tenant.</h1><p>Ask an administrator of this tenant for an enrolment link.</p></main>",
    }),
  );
}
