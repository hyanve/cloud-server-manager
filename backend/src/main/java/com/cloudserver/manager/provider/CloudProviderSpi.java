package com.cloudserver.manager.provider;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;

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

    default RuleOperationResult toggleRuleEnabled(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String ruleId,
            boolean enabled
    ) {
        throw new BizException(ErrorCode.BAD_REQUEST, "当前云厂商暂不支持单条规则启用/禁用");
    }

    record SyncResult(List<SyncedServer> servers, List<SyncedSecurityGroup> securityGroups) {
    }
}
