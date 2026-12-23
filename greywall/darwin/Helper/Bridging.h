#import <Foundation/Foundation.h>
#import <bsm/libbsm.h>

// Re-declare NSXPCConnection's private-but-stable `auditToken` property so Swift
// can read it. The audit token is the kernel's tamper-proof identity of the XPC
// peer; authorizing on it (rather than `xpc_connection_get_pid`, which is racy
// and PID-reuse-prone) is what `PeerAuth`'s defense-in-depth check needs (SR2).
// `setCodeSigningRequirement` (SR1) uses the same token internally; this exposes
// it for the independent second layer.
@interface NSXPCConnection (GreywatchAuditToken)
@property (nonatomic, readonly) audit_token_t auditToken;
@end
