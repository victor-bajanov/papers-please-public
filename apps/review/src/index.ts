// SPDX-License-Identifier: BUSL-1.1
/**
 * The deployable review Worker (`review`, `review-dev`; spec §5, plan
 * SR-D16). Its one named entrypoint is `ReviewApi` (`review(input)`), which
 * the approvals Worker binds; the default handler answers 404 to every
 * fetch, and the config gives it no route and no workers.dev URL.
 *
 * The tree-sitter runtime and grammars are bundled as compiled wasm modules
 * and handed to the entrypoint, which builds one comment stripper per isolate
 * from them.
 */
import { createReviewWorker } from "@papers-please/review/entry";
import { TREE_SITTER_MODULES } from "@papers-please/review/grammars";

const worker = createReviewWorker({ modules: TREE_SITTER_MODULES });

export const ReviewApi = worker.ReviewApi;
export default worker.handler;
