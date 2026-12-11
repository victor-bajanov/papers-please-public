// SPDX-License-Identifier: BUSL-1.1
// The pp side of pp-agent's XPC interface v1 (plan 2026-11-27 §2.3, D3, D19, D20; K4, K6, K9).
//
// One NSXPCConnection per call. The agent must satisfy the code-signing requirement given by the
// caller (setCodeSigningRequirement:, needs macOS 13; gated on 14, the agent's own deployment
// target, else PP_AGENT_UNSUPPORTED: fail closed).
// The first of the reply and the error handler wins; the wait is bounded by timeout_ms, then the
// connection is invalidated. Reply bytes are copied to the caller's buffer only by the calling
// thread after the wait, so a late reply never touches it. Everything runs inside @autoreleasepool
// and @try/@catch (...): no exception crosses into Rust, and @finally invalidates the connection
// on every path. Reply classification is the pure pp_agent_classify (tested from sys.rs). The
// service and the requirement come only from the arguments.

#import <Foundation/Foundation.h>

#include <string.h>

#include "pp_agent_xpc.h"

NS_ASSUME_NONNULL_BEGIN

// The protocol, named and spelled as XPCProtocol.swift pins it (@objc(PPAgentXPC)).
@protocol PPAgentXPC
- (void)publicKeyWithReply:(void (^)(NSData *_Nullable data, NSInteger code))reply;
- (void)createKeyWithReply:(void (^)(NSData *_Nullable data, NSInteger code))reply;
- (void)signBase:(NSData *)base withReply:(void (^)(NSData *_Nullable data, NSInteger code))reply;
@end

// The outcome of one call: the first answer wins (the reply, the error handler or the timeout).
@interface PPAgentCallResult : NSObject
- (BOOL)finishWithStatus:(int32_t)status data:(nullable NSData *)data;
- (int32_t)status;
- (nullable NSData *)data;
@end

@implementation PPAgentCallResult {
    BOOL _done;
    int32_t _status;
    NSData *_Nullable _data;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _done = NO;
        _status = PP_AGENT_TIMEOUT;
        _data = nil;
    }
    return self;
}

- (BOOL)finishWithStatus:(int32_t)status data:(nullable NSData *)data {
    @synchronized(self) {
        if (_done) {
            return NO;
        }
        _done = YES;
        _status = status;
        _data = data;
        return YES;
    }
}

- (int32_t)status {
    @synchronized(self) {
        return _status;
    }
}

- (nullable NSData *)data {
    @synchronized(self) {
        return _data;
    }
}
@end

NS_ASSUME_NONNULL_END

int32_t pp_agent_classify(int has_data, size_t data_len, int64_t code, size_t out_cap) {
    switch (code) {
        case PP_AGENT_OK:
            return (has_data && data_len <= out_cap) ? PP_AGENT_OK : PP_AGENT_BAD_REPLY;
        case PP_AGENT_NO_KEY:
        case PP_AGENT_KEY_EXISTS:
        case PP_AGENT_REFUSED:
        case PP_AGENT_FAILED:
            return has_data ? PP_AGENT_BAD_REPLY : (int32_t)code;
        default:
            return PP_AGENT_BAD_REPLY;
    }
}

// The agent's (data, code) as a shim status: anything but NSData (or nil) is PP_AGENT_BAD_REPLY,
// then pp_agent_classify.
static int32_t pp_agent_classify_reply(id _Nullable data, NSInteger code, size_t out_cap) {
    if (data == nil) {
        return pp_agent_classify(0, 0, (int64_t)code, out_cap);
    }
    if (![data isKindOfClass:[NSData class]]) {
        return PP_AGENT_BAD_REPLY;
    }
    return pp_agent_classify(1, (size_t)[(NSData *)data length], (int64_t)code, out_cap);
}

API_AVAILABLE(macos(14.0))
static int32_t pp_agent_call_13(uint32_t op, NSString *service, NSString *requirement,
                                NSData *input, uint8_t *out, size_t out_cap, size_t *out_len,
                                uint32_t timeout_ms) {
    NSXPCConnection *connection = [[NSXPCConnection alloc] initWithMachServiceName:service
                                                                           options:0];
    PPAgentCallResult *result = [[PPAgentCallResult alloc] init];
    @try {
        // Raises (caught at the boundary) when the requirement does not compile.
        [connection setCodeSigningRequirement:requirement];
        connection.remoteObjectInterface =
            [NSXPCInterface interfaceWithProtocol:@protocol(PPAgentXPC)];

        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        void (^reply)(NSData *_Nullable, NSInteger) = ^(NSData *_Nullable data, NSInteger code) {
            int32_t status = pp_agent_classify_reply(data, code, out_cap);
            if ([result finishWithStatus:status data:(status == PP_AGENT_OK ? data : nil)]) {
                dispatch_semaphore_signal(done);
            }
        };
        [connection resume];
        id<PPAgentXPC> proxy = [connection remoteObjectProxyWithErrorHandler:^(NSError *error) {
            // No such service, invalidated or interrupted, or a code-signing refusal (D14).
            (void)error;
            if ([result finishWithStatus:PP_AGENT_UNAVAILABLE data:nil]) {
                dispatch_semaphore_signal(done);
            }
        }];
        switch (op) {
            case PP_AGENT_OP_PUBLIC_KEY:
                [proxy publicKeyWithReply:reply];
                break;
            case PP_AGENT_OP_CREATE_KEY:
                [proxy createKeyWithReply:reply];
                break;
            default:
                [proxy signBase:input withReply:reply];
                break;
        }
        dispatch_time_t deadline =
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeout_ms * (int64_t)NSEC_PER_MSEC);
        if (dispatch_semaphore_wait(done, deadline) != 0) {
            // Timed out; if an answer won the race since, it stands.
            [result finishWithStatus:PP_AGENT_TIMEOUT data:nil];
        }
        // The @finally invalidates on every path, an exception included (review N1).
    } @finally {
        [connection invalidate];
    }

    // Any answer that comes later is dropped by the result object; only this thread copies.
    int32_t status = [result status];
    if (status != PP_AGENT_OK) {
        return status;
    }
    NSData *data = [result data];
    if (data == nil || data.length > out_cap) {
        return PP_AGENT_BAD_REPLY;
    }
    if (data.length > 0) {
        memcpy(out, data.bytes, data.length);
    }
    *out_len = data.length;
    return PP_AGENT_OK;
}

int32_t pp_agent_call(uint32_t op, const char *service, const char *requirement,
                      const uint8_t *input, size_t input_len, uint8_t *out, size_t out_cap,
                      size_t *out_len, uint32_t timeout_ms) {
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (service == NULL || requirement == NULL || out == NULL || out_len == NULL ||
        (input == NULL && input_len != 0)) {
        return PP_AGENT_BAD_ARGUMENT;
    }
    if (input_len > PP_AGENT_MAX_INPUT) {
        return PP_AGENT_BAD_ARGUMENT;
    }
    switch (op) {
        case PP_AGENT_OP_PUBLIC_KEY:
        case PP_AGENT_OP_CREATE_KEY:
            if (input_len != 0) {
                return PP_AGENT_BAD_ARGUMENT;
            }
            break;
        case PP_AGENT_OP_SIGN:
            break;
        default:
            return PP_AGENT_BAD_ARGUMENT;
    }
    @autoreleasepool {
        @try {
            NSString *name = [NSString stringWithUTF8String:service];
            NSString *req = [NSString stringWithUTF8String:requirement];
            if (name == nil || req == nil) {
                return PP_AGENT_BAD_ARGUMENT;
            }
            NSData *data = input_len == 0 ? [NSData data]
                                          : [NSData dataWithBytes:input length:input_len];
            if (@available(macOS 14.0, *)) {
                return pp_agent_call_13(op, name, req, data, out, out_cap, out_len, timeout_ms);
            }
            return PP_AGENT_UNSUPPORTED;
        } @catch (...) {
            // Any exception, Objective-C or foreign: nothing unwinds into Rust (review N1).
            *out_len = 0;
            return PP_AGENT_BAD_ARGUMENT;
        }
    }
}
