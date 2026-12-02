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
        String description,
        Boolean disabled
) {
    public NormalizedFirewallRule(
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
        this(ruleId, direction, action, ipVersion, protocol, portRange, cidr, remoteGroup, priority, description, false);
    }
}
