#ifndef GREYWATCH_ESF_BRIDGING_H
#define GREYWATCH_ESF_BRIDGING_H

/* Header for the ES Go core c-archive (esfcore, built as libgreywatchesfs.a via
 * `just esfcore`; the generated header lands in esfcore/out). Exposes the
 * gwfs_* control surface main.swift drives: start/stop the es_new_client, push
 * the rules for matching, and drain buffered fs frames. */
#include "libgreywatchesfs.h"

#import <Foundation/Foundation.h>
#import <bsm/libbsm.h>

// NSXPCConnection's private-but-stable
// `auditToken` (as Helper/Bridging.h): the kernel's identity of the XPC
// peer. The extension checks the host app's code requirement on it and
// mutes that process by it (gwfs_mute_host).
@interface NSXPCConnection (GreywatchESFAuditToken)
@property (nonatomic, readonly) audit_token_t auditToken;
@end

#endif /* GREYWATCH_ESF_BRIDGING_H */
