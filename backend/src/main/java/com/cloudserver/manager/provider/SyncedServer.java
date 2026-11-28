package com.cloudserver.manager.provider;

import java.util.List;
import java.util.Map;

public record SyncedServer(
        String resourceKind,
        String remoteId,
        String name,
        String hostname,
        String status,
        String region,
        Integer cpuCores,
        Integer memoryMib,
        Integer diskGib,
        String osName,
        String ipv4Public,
        String ipv6Public,
        String ipv4Private,
        List<String> securityGroupIds,
        Map<String, Object> ext
) {
}
