package com.cloudserver.manager.provider;

import java.util.List;

public interface CloudProviderSpi {

    ProviderType providerType();

    String validateCredentials(ProviderContext ctx);

    List<RegionOption> listRegions(ProviderContext ctx);

    SyncResult syncAll(ProviderContext ctx);

    void executePowerAction(ProviderContext ctx, String resourceKind, String remoteId, String region, PowerAction action);

    SyncedServer refreshServer(ProviderContext ctx, String resourceKind, String remoteId, String region);

    SyncedSecurityGroup refreshSecurityGroup(ProviderContext ctx, String resourceKind, String remoteId, String region);

    RuleOperationResult addRules(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            List<AddRuleCommand> commands
    );

    RuleOperationResult updateRule(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String ruleId,
            AddRuleCommand command
    );

    RuleOperationResult deleteRule(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String direction,
            String ruleId
    );

    record SyncResult(List<SyncedServer> servers, List<SyncedSecurityGroup> securityGroups) {
    }
}
