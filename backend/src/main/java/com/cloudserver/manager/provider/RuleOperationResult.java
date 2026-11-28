package com.cloudserver.manager.provider;

import java.util.List;

public record RuleOperationResult(
        SyncedSecurityGroup refreshedGroup,
        List<String> warnings
) {
}
