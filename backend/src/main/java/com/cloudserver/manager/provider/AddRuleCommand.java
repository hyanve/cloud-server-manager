package com.cloudserver.manager.provider;

public record AddRuleCommand(
        String direction,
        String action,
        String protocol,
        String portRange,
        String cidr,
        Integer priority,
        String description
) {
}
