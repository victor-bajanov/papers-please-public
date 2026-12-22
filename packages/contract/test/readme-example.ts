// SPDX-License-Identifier: Apache-2.0
import {
  APPROVAL_CONTRACT,
  concat,
  displayDigestHex,
  hex,
  lp,
  sha256,
  type Caller,
  type Display,
  type ProviderApi,
  type RequestResult,
} from "@papers-please/contract";

type Outcome = { done: true } | { done: false; approval: RequestResult };

/** Deletes a project, but only under a grant for exactly this deletion. */
export async function deleteProject(
  approvals: ProviderApi,
  caller: Caller,
  projectId: string,
  send: () => Promise<void>,
): Promise<Outcome> {
  // Once per isolate is enough in a real caller.
  const { contract, minContract } = await approvals.hello();
  if (APPROVAL_CONTRACT < minContract || APPROVAL_CONTRACT > contract) {
    throw new Error("approval contract mismatch");
  }

  // What the approver sees. Your code writes it, not the model.
  const capability = "example:projects.delete";
  const target = { kind: "project", value: projectId };
  const action = `Delete the project ${projectId}`;
  const display: Display = { headline: "Delete a project", facts: { project: projectId } };

  // What will run. Put everything that decides it in here, length-prefixed.
  const parts = ["example-request-v1", capability, "DELETE", `/v1/projects/${projectId}`];
  const requestDigest = hex(await sha256(concat(...parts.map((p) => lp(p)))));
  const displayDigest = await displayDigestHex(display, action);

  // Redeem first: this succeeds only if this exact request was already approved.
  const grant = await approvals.redeemGrant({ caller, capability, target, requestDigest, displayDigest });
  if (!grant.ok) {
    const approval = await approvals.requestApproval({
      caller,
      capability,
      target,
      display,
      action,
      requestDigest,
      displayDigest,
      tier: 2,
      minTier: 2,
      grant: "once",
      channel: "push",
      idempotencyKey: requestDigest + displayDigest + caller.sessionRef,
    });
    return { done: false, approval };
  }

  const report = (outcome: "executed" | "failed") =>
    approvals.reportOutcome({ caller, grantId: grant.grantId, outcome }).catch(() => {});
  try {
    await send();
  } catch (error) {
    await report("failed");
    throw error;
  }
  await report("executed");
  return { done: true };
}
