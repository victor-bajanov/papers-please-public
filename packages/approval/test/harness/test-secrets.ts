// SPDX-License-Identifier: BUSL-1.1
/**
 * Test-only secret bindings for the workerd test pools. Public test data,
 * never a deployment secret.
 *
 * - APPROVAL_STATE_KEY: 32 fixed bytes (0x00…0x1f), standard base64, the
 *   shape `openssl rand -base64 32` produces for the real secret.
 * - VAPID key pair: RFC 8291 Appendix A's sender key (as
 *   spikes/device-kit/vitest.config.ts uses it), the private half as the full
 *   P-256 JWK (kty, crv, x, y, d) the Worker expects (Q20).
 */
export const TEST_SECRETS = {
  APPROVAL_STATE_KEY: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
  VAPID_PUBLIC_KEY: "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
  VAPID_PRIVATE_KEY: JSON.stringify({
    kty: "EC",
    crv: "P-256",
    x: "_jP0qw3qcZFNtVgj9ztUlI9BMG2SBzLbuaWaUyhkgiA",
    y: "Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
    d: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw",
  }),
} as const;
