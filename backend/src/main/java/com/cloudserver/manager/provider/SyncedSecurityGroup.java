package com.cloudserver.manager.provider;

import java.util.List;

public record SyncedSecurityGroup(
        String resourceKind,
        String remoteId,
        String name,
        String region,
        String description,
        String defaultInboundPolicy,
        String defaultOutboundPolicy,
        List<NormalizedFirewallRule> rules,
        List<String> boundServerIds
) {
}
