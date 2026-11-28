package com.cloudserver.manager.provider.aliyun;

import com.aliyun.ecs20140526.Client;
import com.aliyun.ecs20140526.models.AuthorizeSecurityGroupEgressRequest;
import com.aliyun.ecs20140526.models.AuthorizeSecurityGroupRequest;
import com.aliyun.ecs20140526.models.DescribeInstancesRequest;
import com.aliyun.ecs20140526.models.DescribeInstancesResponse;
import com.aliyun.ecs20140526.models.DescribeInstancesResponseBody;
import com.aliyun.ecs20140526.models.DescribeRegionsRequest;
import com.aliyun.ecs20140526.models.DescribeRegionsResponse;
import com.aliyun.ecs20140526.models.DescribeSecurityGroupAttributeRequest;
import com.aliyun.ecs20140526.models.DescribeSecurityGroupAttributeResponse;
import com.aliyun.ecs20140526.models.DescribeSecurityGroupAttributeResponseBody;
import com.aliyun.ecs20140526.models.DescribeSecurityGroupsRequest;
import com.aliyun.ecs20140526.models.DescribeSecurityGroupsResponse;
import com.aliyun.ecs20140526.models.DescribeSecurityGroupsResponseBody;
import com.aliyun.ecs20140526.models.ModifySecurityGroupEgressRuleRequest;
import com.aliyun.ecs20140526.models.ModifySecurityGroupRuleRequest;
import com.aliyun.ecs20140526.models.RebootInstanceRequest;
import com.aliyun.ecs20140526.models.RevokeSecurityGroupEgressRequest;
import com.aliyun.ecs20140526.models.RevokeSecurityGroupRequest;
import com.aliyun.ecs20140526.models.StartInstanceRequest;
import com.aliyun.ecs20140526.models.StopInstanceRequest;
import com.aliyun.tea.TeaException;
import com.aliyun.teaopenapi.models.Config;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.provider.AddRuleCommand;
import com.cloudserver.manager.provider.CloudProviderSpi;
import com.cloudserver.manager.provider.NormalizedFirewallRule;
import com.cloudserver.manager.provider.PowerAction;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderType;
import com.cloudserver.manager.provider.RegionOption;
import com.cloudserver.manager.provider.RuleOperationResult;
import com.cloudserver.manager.provider.SyncedSecurityGroup;
import com.cloudserver.manager.provider.SyncedServer;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Component
public class AliyunEcsProvider implements CloudProviderSpi {

    private static final String DEFAULT_ENDPOINT = "ecs.aliyuncs.com";

    @Override
    public ProviderType providerType() {
        return ProviderType.ALIYUN_ECS;
    }

    @Override
    public String validateCredentials(ProviderContext ctx) {
        List<RegionOption> regions = listRegions(ctx);
        return "Connected to Aliyun ECS (" + regions.size() + " regions available)";
    }

    @Override
    public List<RegionOption> listRegions(ProviderContext ctx) {
        try {
            Client client = createClient(ctx, null);
            DescribeRegionsResponse resp = client.describeRegions(new DescribeRegionsRequest().setAcceptLanguage("zh-CN"));
            if (resp == null || resp.getBody() == null || resp.getBody().getRegions() == null
                    || resp.getBody().getRegions().getRegion() == null) {
                return List.of();
            }
            return resp.getBody().getRegions().getRegion().stream()
                    .map(r -> new RegionOption(r.getRegionId(), r.getLocalName()))
                    .toList();
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Aliyun ECS request failed: " + e.getMessage());
        }
    }

    @Override
    public SyncResult syncAll(ProviderContext ctx) {
        List<String> regions = ctx.scopeStringList("regions");
        if (regions.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Please select at least one Aliyun region");
        }

        List<SyncedServer> servers = new ArrayList<>();
        List<SyncedSecurityGroup> securityGroups = new ArrayList<>();

        for (String region : regions) {
            List<SyncedServer> regionServers = syncRegionInstances(ctx, region);
            servers.addAll(regionServers);

            Map<String, List<String>> sgToServers = new LinkedHashMap<>();
            for (SyncedServer s : regionServers) {
                if (s.securityGroupIds() != null) {
                    for (String sgId : s.securityGroupIds()) {
                        sgToServers.computeIfAbsent(sgId, k -> new ArrayList<>()).add(s.remoteId());
                    }
                }
            }

            List<SyncedSecurityGroup> regionGroups = syncRegionSecurityGroups(ctx, region, sgToServers);
            securityGroups.addAll(regionGroups);
        }

        return new SyncResult(servers, securityGroups);
    }

    @Override
    public void executePowerAction(ProviderContext ctx, String resourceKind, String remoteId, String region, PowerAction action) {
        try {
            Client client = createClient(ctx, region);
            switch (action) {
                case START -> client.startInstance(new StartInstanceRequest().setInstanceId(remoteId));
                case STOP -> client.stopInstance(new StopInstanceRequest().setInstanceId(remoteId).setForceStop(false));
                case FORCE_STOP -> client.stopInstance(new StopInstanceRequest().setInstanceId(remoteId).setForceStop(true));
                case REBOOT -> client.rebootInstance(new RebootInstanceRequest().setInstanceId(remoteId).setForceStop(false));
            }
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Aliyun power action failed: " + e.getMessage());
        }
    }

    @Override
    public SyncedServer refreshServer(ProviderContext ctx, String resourceKind, String remoteId, String region) {
        try {
            Client client = createClient(ctx, region);
            DescribeInstancesResponse resp = client.describeInstances(new DescribeInstancesRequest()
                    .setRegionId(region)
                    .setInstanceIds("[\"" + remoteId + "\"]"));
            if (resp.getBody() == null || resp.getBody().getInstances() == null
                    || resp.getBody().getInstances().getInstance() == null
                    || resp.getBody().getInstances().getInstance().isEmpty()) {
                throw new BizException(ErrorCode.NOT_FOUND, "Aliyun instance not found: " + remoteId);
            }
            return mapInstance(resp.getBody().getInstances().getInstance().get(0));
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Aliyun refresh server failed: " + e.getMessage());
        }
    }

    @Override
    public SyncedSecurityGroup refreshSecurityGroup(ProviderContext ctx, String resourceKind, String remoteId, String region) {
        try {
            Client client = createClient(ctx, region);
            DescribeSecurityGroupsResponse listResp = client.describeSecurityGroups(new DescribeSecurityGroupsRequest()
                    .setRegionId(region)
                    .setSecurityGroupId(remoteId));
            String name = remoteId;
            String desc = "";
            if (listResp.getBody() != null && listResp.getBody().getSecurityGroups() != null
                    && listResp.getBody().getSecurityGroups().getSecurityGroup() != null
                    && !listResp.getBody().getSecurityGroups().getSecurityGroup().isEmpty()) {
                var sg = listResp.getBody().getSecurityGroups().getSecurityGroup().get(0);
                name = sg.getSecurityGroupName() != null ? sg.getSecurityGroupName() : remoteId;
                desc = sg.getDescription() != null ? sg.getDescription() : "";
            }
            List<NormalizedFirewallRule> rules = fetchSecurityGroupRules(client, region, remoteId);
            return new SyncedSecurityGroup(
                    "aliyun_sg",
                    remoteId,
                    name,
                    region,
                    desc,
                    "drop",
                    "allow",
                    rules,
                    List.of()
            );
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Aliyun refresh security group failed: " + e.getMessage());
        }
    }

    @Override
    public RuleOperationResult addRules(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            List<AddRuleCommand> commands
    ) {
        try {
            Client client = createClient(ctx, region);
            List<AuthorizeSecurityGroupRequest.AuthorizeSecurityGroupRequestPermissions> inboundPerms = new ArrayList<>();
            List<AuthorizeSecurityGroupEgressRequest.AuthorizeSecurityGroupEgressRequestPermissions> outboundPerms = new ArrayList<>();

            for (AddRuleCommand cmd : commands) {
                String proto = AliyunRuleMapper.toAliyunProtocol(cmd.protocol());
                String portRange = AliyunRuleMapper.toAliyunPortRange(proto, cmd.portRange());
                String policy = AliyunRuleMapper.toAliyunPolicy(cmd.action());
                String priority = String.valueOf(cmd.priority() != null ? Math.max(1, Math.min(100, cmd.priority())) : 1);
                String cidr = (cmd.cidr() == null || cmd.cidr().isBlank() || "any".equalsIgnoreCase(cmd.cidr().trim()))
                        ? "0.0.0.0/0"
                        : cmd.cidr().trim();
                boolean isV6 = AliyunRuleMapper.isIpv6Cidr(cidr);

                if (AliyunRuleMapper.isOutbound(cmd.direction())) {
                    var perm = new AuthorizeSecurityGroupEgressRequest.AuthorizeSecurityGroupEgressRequestPermissions()
                            .setIpProtocol(proto)
                            .setPortRange(portRange)
                            .setPolicy(policy)
                            .setPriority(priority)
                            .setDescription(cmd.description() != null ? cmd.description() : "");
                    if (isV6) {
                        perm.setIpv6DestCidrIp(cidr);
                    } else {
                        perm.setDestCidrIp(cidr);
                    }
                    outboundPerms.add(perm);
                } else {
                    var perm = new AuthorizeSecurityGroupRequest.AuthorizeSecurityGroupRequestPermissions()
                            .setIpProtocol(proto)
                            .setPortRange(portRange)
                            .setPolicy(policy)
                            .setPriority(priority)
                            .setDescription(cmd.description() != null ? cmd.description() : "");
                    if (isV6) {
                        perm.setIpv6SourceCidrIp(cidr);
                    } else {
                        perm.setSourceCidrIp(cidr);
                    }
                    inboundPerms.add(perm);
                }
            }

            if (!inboundPerms.isEmpty()) {
                client.authorizeSecurityGroup(new AuthorizeSecurityGroupRequest()
                        .setRegionId(region)
                        .setSecurityGroupId(remoteGroupId)
                        .setPermissions(inboundPerms));
            }
            if (!outboundPerms.isEmpty()) {
                client.authorizeSecurityGroupEgress(new AuthorizeSecurityGroupEgressRequest()
                        .setRegionId(region)
                        .setSecurityGroupId(remoteGroupId)
                        .setPermissions(outboundPerms));
            }

            return new RuleOperationResult(refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region), List.of());
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to add Aliyun security group rule: " + e.getMessage());
        }
    }

    @Override
    public RuleOperationResult updateRule(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String ruleId,
            AddRuleCommand command
    ) {
        try {
            Client client = createClient(ctx, region);
            String proto = AliyunRuleMapper.toAliyunProtocol(command.protocol());
            String portRange = AliyunRuleMapper.toAliyunPortRange(proto, command.portRange());
            String policy = AliyunRuleMapper.toAliyunPolicy(command.action());
            String priority = String.valueOf(command.priority() != null ? Math.max(1, Math.min(100, command.priority())) : 1);
            String cidr = (command.cidr() == null || command.cidr().isBlank() || "any".equalsIgnoreCase(command.cidr().trim()))
                    ? "0.0.0.0/0"
                    : command.cidr().trim();
            boolean isV6 = AliyunRuleMapper.isIpv6Cidr(cidr);
            String description = command.description() != null ? command.description() : "";

            if (AliyunRuleMapper.isOutbound(command.direction())) {
                ModifySecurityGroupEgressRuleRequest req = new ModifySecurityGroupEgressRuleRequest()
                        .setRegionId(region)
                        .setSecurityGroupId(remoteGroupId)
                        .setSecurityGroupRuleId(ruleId)
                        .setIpProtocol(proto)
                        .setPortRange(portRange)
                        .setPolicy(policy)
                        .setPriority(priority)
                        .setDescription(description);
                if (isV6) {
                    req.setIpv6DestCidrIp(cidr);
                } else {
                    req.setDestCidrIp(cidr);
                }
                client.modifySecurityGroupEgressRule(req);
            } else {
                ModifySecurityGroupRuleRequest req = new ModifySecurityGroupRuleRequest()
                        .setRegionId(region)
                        .setSecurityGroupId(remoteGroupId)
                        .setSecurityGroupRuleId(ruleId)
                        .setIpProtocol(proto)
                        .setPortRange(portRange)
                        .setPolicy(policy)
                        .setPriority(priority)
                        .setDescription(description);
                if (isV6) {
                    req.setIpv6SourceCidrIp(cidr);
                } else {
                    req.setSourceCidrIp(cidr);
                }
                client.modifySecurityGroupRule(req);
            }

            return new RuleOperationResult(refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region), List.of());
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to update Aliyun security group rule: " + e.getMessage());
        }
    }

    @Override
    public RuleOperationResult deleteRule(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String direction,
            String ruleId
    ) {
        try {
            Client client = createClient(ctx, region);
            if (AliyunRuleMapper.isOutbound(direction)) {
                client.revokeSecurityGroupEgress(new RevokeSecurityGroupEgressRequest()
                        .setRegionId(region)
                        .setSecurityGroupId(remoteGroupId)
                        .setSecurityGroupRuleId(List.of(ruleId)));
            } else {
                client.revokeSecurityGroup(new RevokeSecurityGroupRequest()
                        .setRegionId(region)
                        .setSecurityGroupId(remoteGroupId)
                        .setSecurityGroupRuleId(List.of(ruleId)));
            }
            return new RuleOperationResult(refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region), List.of());
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to revoke Aliyun security group rule: " + e.getMessage());
        }
    }

    private List<SyncedServer> syncRegionInstances(ProviderContext ctx, String region) {
        try {
            Client client = createClient(ctx, region);
            List<SyncedServer> servers = new ArrayList<>();
            int pageNumber = 1;
            int pageSize = 100;
            while (true) {
                DescribeInstancesResponse resp = client.describeInstances(new DescribeInstancesRequest()
                        .setRegionId(region)
                        .setPageNumber(pageNumber)
                        .setPageSize(pageSize));
                if (resp.getBody() == null || resp.getBody().getInstances() == null
                        || resp.getBody().getInstances().getInstance() == null) {
                    break;
                }
                List<DescribeInstancesResponseBody.DescribeInstancesResponseBodyInstancesInstance> batch =
                        resp.getBody().getInstances().getInstance();
                for (var inst : batch) {
                    servers.add(mapInstance(inst));
                }
                int total = resp.getBody().getTotalCount() != null ? resp.getBody().getTotalCount() : 0;
                if (servers.size() >= total || batch.size() < pageSize) {
                    break;
                }
                pageNumber++;
            }
            return servers;
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to sync Aliyun instances in " + region + ": " + e.getMessage());
        }
    }

    private List<SyncedSecurityGroup> syncRegionSecurityGroups(
            ProviderContext ctx,
            String region,
            Map<String, List<String>> sgToServers
    ) {
        try {
            Client client = createClient(ctx, region);
            List<SyncedSecurityGroup> groups = new ArrayList<>();
            int pageNumber = 1;
            int pageSize = 100;
            while (true) {
                DescribeSecurityGroupsResponse resp = client.describeSecurityGroups(new DescribeSecurityGroupsRequest()
                        .setRegionId(region)
                        .setPageNumber(pageNumber)
                        .setPageSize(pageSize));
                if (resp.getBody() == null || resp.getBody().getSecurityGroups() == null
                        || resp.getBody().getSecurityGroups().getSecurityGroup() == null) {
                    break;
                }
                List<DescribeSecurityGroupsResponseBody.DescribeSecurityGroupsResponseBodySecurityGroupsSecurityGroup> batch =
                        resp.getBody().getSecurityGroups().getSecurityGroup();
                for (var sg : batch) {
                    List<NormalizedFirewallRule> rules = fetchSecurityGroupRules(client, region, sg.getSecurityGroupId());
                    groups.add(new SyncedSecurityGroup(
                            "aliyun_sg",
                            sg.getSecurityGroupId(),
                            sg.getSecurityGroupName() != null ? sg.getSecurityGroupName() : sg.getSecurityGroupId(),
                            region,
                            sg.getDescription() != null ? sg.getDescription() : "",
                            "drop",
                            "allow",
                            rules,
                            sgToServers.getOrDefault(sg.getSecurityGroupId(), List.of())
                    ));
                }
                int total = resp.getBody().getTotalCount() != null ? resp.getBody().getTotalCount() : 0;
                if (groups.size() >= total || batch.size() < pageSize) {
                    break;
                }
                pageNumber++;
            }
            return groups;
        } catch (TeaException e) {
            throw translateTeaException(e);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to sync Aliyun security groups in " + region + ": " + e.getMessage());
        }
    }

    private List<NormalizedFirewallRule> fetchSecurityGroupRules(Client client, String region, String sgId) throws Exception {
        DescribeSecurityGroupAttributeResponse attrResp = client.describeSecurityGroupAttribute(
                new DescribeSecurityGroupAttributeRequest()
                        .setRegionId(region)
                        .setSecurityGroupId(sgId)
        );
        if (attrResp.getBody() == null || attrResp.getBody().getPermissions() == null
                || attrResp.getBody().getPermissions().getPermission() == null) {
            return List.of();
        }
        List<NormalizedFirewallRule> rules = new ArrayList<>();
        for (DescribeSecurityGroupAttributeResponseBody.DescribeSecurityGroupAttributeResponseBodyPermissionsPermission perm :
                attrResp.getBody().getPermissions().getPermission()) {
            String dir = AliyunRuleMapper.fromAliyunDirection(perm.getDirection());
            boolean outbound = "outbound".equals(dir);

            String ipv4Cidr = outbound ? perm.getDestCidrIp() : perm.getSourceCidrIp();
            String ipv6Cidr = outbound ? perm.getIpv6DestCidrIp() : perm.getIpv6SourceCidrIp();
            String remoteGroup = outbound ? perm.getDestGroupId() : perm.getSourceGroupId();

            String cidr = null;
            String ipVersion = "ipv4";
            if (ipv6Cidr != null && !ipv6Cidr.isBlank()) {
                cidr = ipv6Cidr;
                ipVersion = "ipv6";
            } else if (ipv4Cidr != null && !ipv4Cidr.isBlank()) {
                cidr = ipv4Cidr;
            }

            Integer priority = null;
            if (perm.getPriority() != null && !perm.getPriority().isBlank()) {
                try {
                    priority = Integer.parseInt(perm.getPriority().trim());
                } catch (NumberFormatException ignored) {
                }
            }

            rules.add(new NormalizedFirewallRule(
                    perm.getSecurityGroupRuleId(),
                    dir,
                    AliyunRuleMapper.fromAliyunPolicy(perm.getPolicy()),
                    ipVersion,
                    AliyunRuleMapper.fromAliyunProtocol(perm.getIpProtocol()),
                    AliyunRuleMapper.fromAliyunPortRange(perm.getPortRange()),
                    cidr,
                    remoteGroup,
                    priority,
                    perm.getDescription()
            ));
        }
        return rules;
    }

    private SyncedServer mapInstance(DescribeInstancesResponseBody.DescribeInstancesResponseBodyInstancesInstance inst) {
        String ipv4Public = null;
        if (inst.getPublicIpAddress() != null && inst.getPublicIpAddress().getIpAddress() != null
                && !inst.getPublicIpAddress().getIpAddress().isEmpty()) {
            ipv4Public = inst.getPublicIpAddress().getIpAddress().get(0);
        } else if (inst.getEipAddress() != null && inst.getEipAddress().getIpAddress() != null
                && !inst.getEipAddress().getIpAddress().isBlank()) {
            ipv4Public = inst.getEipAddress().getIpAddress();
        }

        String ipv4Private = null;
        if (inst.getVpcAttributes() != null && inst.getVpcAttributes().getPrivateIpAddress() != null
                && inst.getVpcAttributes().getPrivateIpAddress().getIpAddress() != null
                && !inst.getVpcAttributes().getPrivateIpAddress().getIpAddress().isEmpty()) {
            ipv4Private = inst.getVpcAttributes().getPrivateIpAddress().getIpAddress().get(0);
        }

        String ipv6Public = null;
        if (inst.getNetworkInterfaces() != null && inst.getNetworkInterfaces().getNetworkInterface() != null) {
            for (var ni : inst.getNetworkInterfaces().getNetworkInterface()) {
                if (ni.getIpv6Sets() != null && ni.getIpv6Sets().getIpv6Set() != null
                        && !ni.getIpv6Sets().getIpv6Set().isEmpty()) {
                    ipv6Public = ni.getIpv6Sets().getIpv6Set().get(0).getIpv6Address();
                    if (ipv6Public != null && !ipv6Public.isBlank()) break;
                }
            }
        }

        Set<String> sgIds = new LinkedHashSet<>();
        if (inst.getSecurityGroupIds() != null && inst.getSecurityGroupIds().getSecurityGroupId() != null) {
            sgIds.addAll(inst.getSecurityGroupIds().getSecurityGroupId());
        }

        Map<String, Object> ext = new LinkedHashMap<>();
        ext.put("instanceType", inst.getInstanceType());
        ext.put("chargeType", inst.getInstanceChargeType());
        ext.put("zoneId", inst.getZoneId());
        ext.put("expiredTime", inst.getExpiredTime());

        return new SyncedServer(
                "aliyun_ecs",
                inst.getInstanceId(),
                inst.getInstanceName() != null && !inst.getInstanceName().isBlank() ? inst.getInstanceName() : inst.getInstanceId(),
                inst.getHostName(),
                normalizeStatus(inst.getStatus()),
                inst.getRegionId(),
                inst.getCpu(),
                inst.getMemory(),
                null,
                inst.getOSName(),
                ipv4Public,
                ipv6Public,
                ipv4Private,
                new ArrayList<>(sgIds),
                ext
        );
    }

    private String normalizeStatus(String aliyunStatus) {
        if (aliyunStatus == null) return "unknown";
        return aliyunStatus.trim().toLowerCase(Locale.ROOT);
    }

    private Client createClient(ProviderContext ctx, String region) throws Exception {
        String akId = ctx.credential("accessKeyId");
        String akSecret = ctx.credential("accessKeySecret");
        if (akId == null || akId.isBlank() || akSecret == null || akSecret.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Aliyun AccessKeyId and AccessKeySecret are required");
        }
        String endpoint = (region != null && !region.isBlank())
                ? "ecs." + region.trim() + ".aliyuncs.com"
                : DEFAULT_ENDPOINT;

        Config config = new Config()
                .setAccessKeyId(akId.trim())
                .setAccessKeySecret(akSecret.trim())
                .setEndpoint(endpoint);
        return new Client(config);
    }

    private BizException translateTeaException(TeaException e) {
        String code = e.getCode() != null ? e.getCode() : "TeaException";
        String msg = e.getMessage() != null ? e.getMessage() : "Aliyun ECS API error";
        return new BizException(ErrorCode.BAD_REQUEST, "阿里云 ECS 接口报错 [" + code + "]: " + msg);
    }
}
