// SPDX-License-Identifier: BUSL-1.1
// The pp side of pp-agent's XPC interface v1 (plan 2026-11-27 §2.3, D3, D20). One plain C function,
// called only from crates/pp-cli/src/sys.rs. The service name and the agent's code-signing
// requirement come only from the arguments; nothing here reads the environment.

#ifndef PP_AGENT_XPC_H
#define PP_AGENT_XPC_H

#include <stddef.h>
#include <stdint.h>

// Operations.
#define PP_AGENT_OP_PUBLIC_KEY 1
#define PP_AGENT_OP_CREATE_KEY 2
#define PP_AGENT_OP_SIGN 3

// The largest input (a signature base) the shim sends.
#define PP_AGENT_MAX_INPUT 4096

// The agent's codes, passed through.
#define PP_AGENT_OK 0
#define PP_AGENT_NO_KEY 1
#define PP_AGENT_KEY_EXISTS 2
#define PP_AGENT_REFUSED 3
#define PP_AGENT_FAILED 4

// The shim's own statuses.
#define PP_AGENT_UNAVAILABLE 100
#define PP_AGENT_TIMEOUT 101
#define PP_AGENT_BAD_REPLY 102
#define PP_AGENT_UNSUPPORTED 103
#define PP_AGENT_BAD_ARGUMENT 104

// One call to the agent over a new NSXPCConnection to `service`, which must satisfy `requirement`.
// `input` (`input_len` bytes, at most PP_AGENT_MAX_INPUT; NULL only when `input_len` is 0) is the
// signature base for PP_AGENT_OP_SIGN and must be empty for the other operations. Waits at most
// `timeout_ms`. On PP_AGENT_OK the reply's bytes are in `out[0..*out_len]`; on every other status
// `*out_len` is 0 and `out` is untouched. Returns 0-4 (the agent's code) or 100-104.
int32_t pp_agent_call(uint32_t op, const char *service, const char *requirement,
                      const uint8_t *input, size_t input_len, uint8_t *out, size_t out_cap,
                      size_t *out_len, uint32_t timeout_ms);

// The classification of an agent reply (data present or not, its length, the code) as a shim
// status: 0-4 pass through; a code outside 0-4, ok without data, non-ok with data, or data longer
// than `out_cap` is PP_AGENT_BAD_REPLY. Pure; exported so it is tested directly (R2 review S2).
int32_t pp_agent_classify(int has_data, size_t data_len, int64_t code, size_t out_cap);

#endif
