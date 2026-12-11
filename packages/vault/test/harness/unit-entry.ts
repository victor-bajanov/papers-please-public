// SPDX-License-Identifier: BUSL-1.1
/**
 * Test-only Worker for the unit pool (Q41): no bindings, no storage, and a
 * default fetch that answers 404 with an empty body for everything, like the
 * real vault entry. Unit tests import src modules directly. Never deployed.
 */
export default {
  async fetch(): Promise<Response> {
    return new Response(null, { status: 404 });
  },
} satisfies ExportedHandler;
