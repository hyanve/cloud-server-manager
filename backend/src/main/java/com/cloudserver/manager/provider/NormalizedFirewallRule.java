package com.cloudserver.manager.provider;

public record NormalizedFirewallRule(
        String ruleId,
        String direction,
        String action,
        String ipVersion,
        String protocol,
        String portRange,
        String cidr,
        String remoteGroup,
        Integer priority,
        String description
) {
}
