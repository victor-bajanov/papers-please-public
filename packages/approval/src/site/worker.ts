// SPDX-License-Identifier: BUSL-1.1
/**
 * The approvals Worker's default export (§2.1): the approval site on tenant
 * hostnames, and the `pp` DeviceApi under `/device/v1/` (phase 4b D1). A raw
 * path under `/device/v1/` goes to `handleDevice` ahead of the site pipeline
 * and its Access check, so no site route is reachable there and no device
 * request reaches an identity adapter; everything else is `handleSite`.
 */
import { handleDevice, isDevicePath } from "../device/handler";
import type { Env } from "../env";
import { handleSite } from "./router";

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    if (isDevicePath(req.url)) return handleDevice(req, env);
    return handleSite(req, env);
  },
} satisfies ExportedHandler<Env>;
