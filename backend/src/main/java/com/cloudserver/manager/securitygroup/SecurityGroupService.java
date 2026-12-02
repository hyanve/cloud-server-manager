package com.cloudserver.manager.securitygroup;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.cloudserver.manager.account.CloudAccountService;
import com.cloudserver.manager.account.entity.CloudAccountEntity;
import com.cloudserver.manager.account.mapper.CloudAccountMapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.compute.CloudSyncService;
import com.cloudserver.manager.network.GeoIpService;
import com.cloudserver.manager.provider.AddRuleCommand;
import com.cloudserver.manager.provider.CloudProviderSpi;
import com.cloudserver.manager.provider.NormalizedFirewallRule;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderRegistry;
import com.cloudserver.manager.provider.RuleOperationResult;
import com.cloudserver.manager.provider.SyncedSecurityGroup;
import com.cloudserver.manager.securitygroup.entity.SecurityGroupEntity;
import com.cloudserver.manager.securitygroup.mapper.SecurityGroupMapper;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

@Service
public class SecurityGroupService {

    private static final Logger log = LoggerFactory.getLogger(SecurityGroupService.class);

    private final SecurityGroupMapper sgMapper;
    private final CloudAccountMapper accountMapper;
    private final CloudAccountService accountService;
    private final CloudSyncService syncService;
    private final ProviderRegistry providerRegistry;
    private final GeoIpService geoIpService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final ConcurrentHashMap<String, ReentrantLock> groupLocks = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ConcurrentHashMap<String, AtomicInteger>> pendingRuleCounts = new ConcurrentHashMap<>();

    public SecurityGroupService(
            SecurityGroupMapper sgMapper,
            CloudAccountMapper accountMapper,
            CloudAccountService accountService,
            CloudSyncService syncService,
            ProviderRegistry providerRegistry,
            GeoIpService geoIpService,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.sgMapper = sgMapper;
        this.accountMapper = accountMapper;
        this.accountService = accountService;
        this.syncService = syncService;
        this.providerRegistry = providerRegistry;
        this.geoIpService = geoIpService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    public List<SecurityGroupSummaryView> listGroups(String accountId, String providerType, String serverId, String q) {
        LambdaQueryWrapper<SecurityGroupEntity> wrapper = new LambdaQueryWrapper<SecurityGroupEntity>()
                .eq(accountId != null && !accountId.isBlank(), SecurityGroupEntity::getAccountId, accountId)
                .eq(providerType != null && !providerType.isBlank(), SecurityGroupEntity::getProviderType, providerType)
                .orderByAsc(SecurityGroupEntity::getName);

        Map<String, String> accountNames = new LinkedHashMap<>();
        for (CloudAccountEntity acc : accountMapper.selectList(null)) {
            accountNames.put(acc.getId(), acc.getName());
        }

        String keyword = q != null && !q.isBlank() ? q.trim().toLowerCase() : null;
        return sgMapper.selectList(wrapper).stream()
                .filter(g -> {
                    if (serverId != null && !serverId.isBlank()) {
                        List<String> bound = readStringList(g.getBoundServerIdsJson());
                        if (!bound.contains(serverId.trim())) {
                            return false;
                        }
                    }
                    if (keyword != null) {
                        return containsIgnoreCase(g.getName(), keyword)
                                || containsIgnoreCase(g.getRemoteId(), keyword)
                                || containsIgnoreCase(g.getDescription(), keyword);
                    }
                    return true;
                })
                .map(g -> toSummaryView(g, accountNames.getOrDefault(g.getAccountId(), g.getAccountId())))
                .toList();
    }

    public SecurityGroupDetailView getDetail(String id) {
        SecurityGroupEntity entity = requireEntity(id);
        CloudAccountEntity account = accountService.requireEntity(entity.getAccountId());
        return toDetailView(entity, account.getName());
    }

    public SecurityGroupDetailView refreshGroup(String id) {
        SecurityGroupEntity existing = requireEntity(id);
        CloudAccountEntity account = accountService.requireEntity(existing.getAccountId());
        ProviderContext ctx = accountService.buildProviderContext(account);
        CloudProviderSpi spi = providerRegistry.get(ctx.providerType());
        log.info("Refreshing security group: id={}, remoteId={}, provider={}, kind={}",
                id, existing.getRemoteId(), existing.getProviderType(), existing.getResourceKind());

        SyncedSecurityGroup refreshed = spi.refreshSecurityGroup(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion());
        SecurityGroupEntity updated = persistRefreshed(existing, account, refreshed);
        return toDetailView(updated, account.getName());
    }

    public RuleOperationView addRules(String id, List<AddRuleCommand> commands, String userId, String clientIp) {
        if (commands == null || commands.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "At least one rule is required");
        }
        LockedMutationOutcome outcome = withGroupLock(id, () -> executeLockedMutation(
                id,
                userId,
                clientIp,
                "sg.rules.added",
                Map.of("addedCount", commands.size()),
                (existing, ctx, spi) -> {
                    log.info("Adding {} rule(s) to security group: id={}, remoteId={}, provider={}",
                            commands.size(), id, existing.getRemoteId(), existing.getProviderType());
                    return spi.addRules(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion(), commands);
                }
        ));
        return new RuleOperationView(toDetailView(outcome.updated(), outcome.accountName()), outcome.warnings());
    }

    public RuleOperationView updateRule(String id, String ruleId, AddRuleCommand command, String userId, String clientIp) {
        if (ruleId == null || ruleId.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "ruleId is required");
        }
        if (command == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "rule is required");
        }
        LockedMutationOutcome outcome = withPendingRule(id, ruleId, () -> withGroupLock(id, () -> executeLockedMutation(
                id,
                userId,
                clientIp,
                "sg.rule.updated",
                Map.of("ruleId", ruleId),
                (existing, ctx, spi) -> {
                    log.info("Updating rule in security group: id={}, remoteId={}, provider={}, ruleId={}",
                            id, existing.getRemoteId(), existing.getProviderType(), ruleId);
                    return spi.updateRule(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion(), ruleId, command);
                }
        )));
        return new RuleOperationView(toDetailView(outcome.updated(), outcome.accountName()), outcome.warnings());
    }

    public RuleOperationView deleteRule(String id, String direction, String ruleId, String userId, String clientIp) {
        if (ruleId == null || ruleId.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "ruleId is required");
        }
        LockedMutationOutcome outcome = withPendingRule(id, ruleId, () -> withGroupLock(id, () -> executeLockedMutation(
                id,
                userId,
                clientIp,
                "sg.rule.deleted",
                Map.of("ruleId", ruleId),
                (existing, ctx, spi) -> {
                    log.info("Deleting rule in security group: id={}, remoteId={}, provider={}, direction={}, ruleId={}",
                            id, existing.getRemoteId(), existing.getProviderType(), direction, ruleId);
                    return spi.deleteRule(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion(), direction, ruleId);
                }
        )));
        return new RuleOperationView(toDetailView(outcome.updated(), outcome.accountName()), outcome.warnings());
    }

    public RuleOperationView toggleRuleEnabled(
            String id,
            String ruleId,
            boolean enabled,
            String userId,
            String clientIp
    ) {
        if (ruleId == null || ruleId.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "ruleId is required");
        }
        LockedMutationOutcome outcome = withPendingRule(id, ruleId, () -> withGroupLock(id, () -> executeLockedMutation(
                id,
                userId,
                clientIp,
                "sg.rule.toggled",
                Map.of("ruleId", ruleId, "enabled", enabled),
                (existing, ctx, spi) -> {
                    log.info("Toggling rule in security group: id={}, remoteId={}, provider={}, ruleId={}, enabled={}",
                            id, existing.getRemoteId(), existing.getProviderType(), ruleId, enabled);
                    return spi.toggleRuleEnabled(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion(), ruleId, enabled);
                }
        )));
        return new RuleOperationView(toDetailView(outcome.updated(), outcome.accountName()), outcome.warnings());
    }

    private <T> T withPendingRule(String groupId, String ruleId, Supplier<T> action) {
        ConcurrentHashMap<String, AtomicInteger> ruleMap =
                pendingRuleCounts.computeIfAbsent(groupId, k -> new ConcurrentHashMap<>());
        ruleMap.computeIfAbsent(ruleId, k -> new AtomicInteger(0)).incrementAndGet();
        try {
            return action.get();
        } finally {
            ruleMap.computeIfPresent(ruleId, (k, count) -> count.decrementAndGet() <= 0 ? null : count);
        }
    }

    private List<String> getPendingRuleIds(String groupId) {
        ConcurrentHashMap<String, AtomicInteger> ruleMap = pendingRuleCounts.get(groupId);
        if (ruleMap == null || ruleMap.isEmpty()) {
            return List.of();
        }
        return ruleMap.entrySet().stream()
                .filter(e -> e.getValue().get() > 0)
                .map(Map.Entry::getKey)
                .sorted()
                .toList();
    }

    private <T> T withGroupLock(String groupId, Supplier<T> action) {
        ReentrantLock lock = groupLocks.computeIfAbsent(groupId, k -> new ReentrantLock(true));
        lock.lock();
        try {
            return action.get();
        } finally {
            lock.unlock();
        }
    }

    private LockedMutationOutcome executeLockedMutation(
            String id,
            String userId,
            String clientIp,
            String auditAction,
            Map<String, Object> extraAuditDetail,
            RuleMutationCallback callback
    ) {
        SecurityGroupEntity existing = requireEntity(id);
        CloudAccountEntity account = accountService.requireEntity(existing.getAccountId());
        ProviderContext ctx = accountService.buildProviderContext(account);
        CloudProviderSpi spi = providerRegistry.get(ctx.providerType());

        RuleOperationResult opResult = callback.execute(existing, ctx, spi);
        SecurityGroupEntity updated = persistRefreshed(existing, account, opResult.refreshedGroup());

        Map<String, Object> auditDetail = new LinkedHashMap<>();
        auditDetail.put("groupName", existing.getName());
        auditDetail.put("provider", existing.getProviderType());
        if (extraAuditDetail != null) {
            auditDetail.putAll(extraAuditDetail);
        }
        auditService.record(userId, auditAction, "security_group", existing.getRemoteId(), clientIp, auditDetail);
        return new LockedMutationOutcome(updated, account.getName(), opResult.warnings());
    }

    private record LockedMutationOutcome(SecurityGroupEntity updated, String accountName, List<String> warnings) {
    }

    @FunctionalInterface
    private interface RuleMutationCallback {
        RuleOperationResult execute(SecurityGroupEntity existing, ProviderContext ctx, CloudProviderSpi spi);
    }

    private SecurityGroupEntity persistRefreshed(
            SecurityGroupEntity existing,
            CloudAccountEntity account,
            SyncedSecurityGroup refreshed
    ) {
        SecurityGroupEntity updated = syncService.toSecurityGroupEntity(account, refreshed, System.currentTimeMillis());
        updated.setId(existing.getId());
        if (updated.getRemoteId() == null || updated.getRemoteId().isBlank()) {
            updated.setRemoteId(existing.getRemoteId());
        }
        if ((refreshed.boundServerIds() == null || refreshed.boundServerIds().isEmpty())
                && existing.getBoundServerIdsJson() != null) {
            updated.setBoundServerIdsJson(existing.getBoundServerIdsJson());
        }
        sgMapper.updateById(updated);
        return updated;
    }

    private SecurityGroupSummaryView toSummaryView(SecurityGroupEntity g, String accountName) {
        List<NormalizedFirewallRule> rules = readRules(g.getRulesJson());
        List<String> boundServers = readStringList(g.getBoundServerIdsJson());
        return new SecurityGroupSummaryView(
                g.getId(),
                g.getAccountId(),
                accountName,
                g.getProviderType(),
                g.getResourceKind(),
                g.getRemoteId(),
                g.getName(),
                g.getRegion(),
                g.getDescription(),
                g.getDefaultInboundPolicy(),
                g.getDefaultOutboundPolicy(),
                rules.size(),
                boundServers,
                g.getSyncedAt()
        );
    }

    private SecurityGroupDetailView toDetailView(SecurityGroupEntity g, String accountName) {
        List<NormalizedFirewallRule> rawRules = readRules(g.getRulesJson());
        List<SecurityGroupRuleView> rules = rawRules.stream().map(this::enrichRule).toList();
        return new SecurityGroupDetailView(
                g.getId(),
                g.getAccountId(),
                accountName,
                g.getProviderType(),
                g.getResourceKind(),
                g.getRemoteId(),
                g.getName(),
                g.getRegion(),
                g.getDescription(),
                g.getDefaultInboundPolicy(),
                g.getDefaultOutboundPolicy(),
                rules,
                readStringList(g.getBoundServerIdsJson()),
                g.getSyncedAt(),
                getPendingRuleIds(g.getId())
        );
    }

    private SecurityGroupRuleView enrichRule(NormalizedFirewallRule r) {
        String countryCode = null;
        String countryName = null;
        if (r.cidr() != null && !r.cidr().isBlank()) {
            String firstCidr = r.cidr().split(",")[0].trim();
            if (!"any".equalsIgnoreCase(firstCidr) && !"0.0.0.0/0".equals(firstCidr) && !"::/0".equals(firstCidr)) {
                GeoIpService.GeoIpInfo info = geoIpService.lookup(firstCidr);
                if (info != null) {
                    countryCode = info.countryCode();
                    countryName = info.countryNameZh();
                }
            }
        }
        return new SecurityGroupRuleView(
                r.ruleId(),
                r.direction(),
                r.action(),
                r.ipVersion(),
                r.protocol(),
                r.portRange(),
                r.cidr(),
                countryCode,
                countryName,
                r.remoteGroup(),
                r.priority(),
                r.description(),
                Boolean.TRUE.equals(r.disabled())
        );
    }

    private SecurityGroupEntity requireEntity(String id) {
        SecurityGroupEntity entity = sgMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Security group not found");
        }
        return entity;
    }

    private boolean containsIgnoreCase(String field, String keyword) {
        return field != null && field.toLowerCase().contains(keyword);
    }

    private List<NormalizedFirewallRule> readRules(String json) {
        if (json == null || json.isBlank()) return Collections.emptyList();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return Collections.emptyList();
        }
    }

    private List<String> readStringList(String json) {
        if (json == null || json.isBlank()) return Collections.emptyList();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return Collections.emptyList();
        }
    }

    public record SecurityGroupSummaryView(
            String id,
            String accountId,
            String accountName,
            String providerType,
            String resourceKind,
            String remoteId,
            String name,
            String region,
            String description,
            String defaultInboundPolicy,
            String defaultOutboundPolicy,
            int rulesCount,
            List<String> boundServerIds,
            long syncedAt
    ) {
    }

    public record SecurityGroupRuleView(
            String ruleId,
            String direction,
            String action,
            String ipVersion,
            String protocol,
            String portRange,
            String cidr,
            String countryCode,
            String countryName,
            String remoteGroup,
            Integer priority,
            String description,
            boolean disabled
    ) {
    }

    public record SecurityGroupDetailView(
            String id,
            String accountId,
            String accountName,
            String providerType,
            String resourceKind,
            String remoteId,
            String name,
            String region,
            String description,
            String defaultInboundPolicy,
            String defaultOutboundPolicy,
            List<SecurityGroupRuleView> rules,
            List<String> boundServerIds,
            long syncedAt,
            List<String> pendingRuleIds
    ) {
    }

    public record RuleOperationView(SecurityGroupDetailView group, List<String> warnings) {
    }
}
