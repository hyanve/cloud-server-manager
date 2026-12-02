package com.cloudserver.manager.compute;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.cloudserver.manager.account.CloudAccountService;
import com.cloudserver.manager.account.entity.CloudAccountEntity;
import com.cloudserver.manager.account.mapper.CloudAccountMapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.compute.entity.ServerInstanceEntity;
import com.cloudserver.manager.compute.mapper.ServerInstanceMapper;
import com.cloudserver.manager.network.GeoIpService;
import com.cloudserver.manager.provider.CloudProviderSpi;
import com.cloudserver.manager.provider.PowerAction;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderRegistry;
import com.cloudserver.manager.provider.SyncedSecurityGroup;
import com.cloudserver.manager.provider.SyncedServer;
import com.cloudserver.manager.proxy.entity.ProxyProfileEntity;
import com.cloudserver.manager.proxy.mapper.ProxyProfileMapper;
import com.cloudserver.manager.securitygroup.entity.SecurityGroupEntity;
import com.cloudserver.manager.securitygroup.mapper.SecurityGroupMapper;
import com.cloudserver.manager.ssh.entity.SshCredentialEntity;
import com.cloudserver.manager.ssh.mapper.SshCredentialMapper;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
public class CloudSyncService {

    private static final Logger log = LoggerFactory.getLogger(CloudSyncService.class);

    private final CloudAccountService accountService;
    private final CloudAccountMapper accountMapper;
    private final ServerInstanceMapper serverMapper;
    private final SecurityGroupMapper securityGroupMapper;
    private final SshCredentialMapper sshCredentialMapper;
    private final ProxyProfileMapper proxyProfileMapper;
    private final ProviderRegistry providerRegistry;
    private final GeoIpService geoIpService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public CloudSyncService(
            CloudAccountService accountService,
            CloudAccountMapper accountMapper,
            ServerInstanceMapper serverMapper,
            SecurityGroupMapper securityGroupMapper,
            SshCredentialMapper sshCredentialMapper,
            ProxyProfileMapper proxyProfileMapper,
            ProviderRegistry providerRegistry,
            GeoIpService geoIpService,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.accountService = accountService;
        this.accountMapper = accountMapper;
        this.serverMapper = serverMapper;
        this.securityGroupMapper = securityGroupMapper;
        this.sshCredentialMapper = sshCredentialMapper;
        this.proxyProfileMapper = proxyProfileMapper;
        this.providerRegistry = providerRegistry;
        this.geoIpService = geoIpService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public AccountSyncSummary syncAccount(String accountId, String userId, String clientIp) {
        CloudAccountEntity account = accountService.requireEntity(accountId);
        ProviderContext ctx = accountService.buildProviderContext(account);
        CloudProviderSpi spi = providerRegistry.get(ctx.providerType());
        log.info("Syncing cloud account: id={}, name={}, provider={}", accountId, account.getName(), account.getProviderType());

        long now = System.currentTimeMillis();
        CloudProviderSpi.SyncResult result;
        try {
            result = spi.syncAll(ctx);
        } catch (Exception ex) {
            String errMsg = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
            log.error("Cloud account sync failed: id={}, name={}, provider={}, error={}",
                    accountId, account.getName(), account.getProviderType(), errMsg, ex);
            accountMapper.update(
                    null,
                    new LambdaUpdateWrapper<CloudAccountEntity>()
                            .eq(CloudAccountEntity::getId, accountId)
                            .set(CloudAccountEntity::getLastSyncStatus, "FAILED")
                            .set(CloudAccountEntity::getLastSyncError, errMsg)
                            .set(CloudAccountEntity::getLastSyncedAt, now)
                            .set(CloudAccountEntity::getUpdatedAt, now)
            );
            throw ex;
        }

        // Upsert servers by (resourceKind, remoteId) to preserve existing ID and SSH config
        List<ServerInstanceEntity> existingServers = serverMapper.selectList(
                new LambdaQueryWrapper<ServerInstanceEntity>().eq(ServerInstanceEntity::getAccountId, accountId)
        );
        Map<String, ServerInstanceEntity> existingByKey = new LinkedHashMap<>();
        for (ServerInstanceEntity existing : existingServers) {
            existingByKey.put(existing.getResourceKind() + ":" + existing.getRemoteId(), existing);
        }
        Set<String> seenKeys = new HashSet<>();
        for (SyncedServer s : result.servers()) {
            String key = s.resourceKind() + ":" + s.remoteId();
            seenKeys.add(key);
            ServerInstanceEntity entity = toServerEntity(account, s, now);
            ServerInstanceEntity prev = existingByKey.get(key);
            if (prev != null) {
                entity.setId(prev.getId());
                copySshFields(prev, entity);
                serverMapper.updateById(entity);
            } else {
                entity.setSshPort(22);
                entity.setSshUsername("root");
                serverMapper.insert(entity);
            }
        }
        for (Map.Entry<String, ServerInstanceEntity> entry : existingByKey.entrySet()) {
            if (!seenKeys.contains(entry.getKey())) {
                serverMapper.deleteById(entry.getValue().getId());
            }
        }

        securityGroupMapper.delete(new LambdaQueryWrapper<SecurityGroupEntity>().eq(SecurityGroupEntity::getAccountId, accountId));
        for (SyncedSecurityGroup sg : result.securityGroups()) {
            securityGroupMapper.insert(toSecurityGroupEntity(account, sg, now));
        }

        accountMapper.update(
                null,
                new LambdaUpdateWrapper<CloudAccountEntity>()
                        .eq(CloudAccountEntity::getId, accountId)
                        .set(CloudAccountEntity::getLastSyncStatus, "SUCCESS")
                        .set(CloudAccountEntity::getLastSyncError, null)
                        .set(CloudAccountEntity::getLastSyncedAt, now)
                        .set(CloudAccountEntity::getUpdatedAt, now)
        );

        auditService.record(
                userId,
                "account.synced",
                "cloud_account",
                accountId,
                clientIp,
                Map.of(
                        "accountName", account.getName(),
                        "serversCount", result.servers().size(),
                        "securityGroupsCount", result.securityGroups().size()
                )
        );

        log.info("Cloud account sync succeeded: id={}, name={}, provider={}, servers={}, securityGroups={}",
                accountId, account.getName(), account.getProviderType(), result.servers().size(), result.securityGroups().size());
        return new AccountSyncSummary(accountId, account.getName(), result.servers().size(), result.securityGroups().size(), now);
    }

    public List<AccountSyncSummary> syncAllEnabled(String userId, String clientIp) {
        List<CloudAccountEntity> accounts = accountMapper.selectList(
                new LambdaQueryWrapper<CloudAccountEntity>().eq(CloudAccountEntity::getEnabled, true)
        );
        List<AccountSyncSummary> summaries = new ArrayList<>();
        for (CloudAccountEntity account : accounts) {
            summaries.add(syncAccount(account.getId(), userId, clientIp));
        }
        return summaries;
    }

    public List<ServerView> listServers(String accountId, String providerType, String status, String q) {
        LambdaQueryWrapper<ServerInstanceEntity> wrapper = new LambdaQueryWrapper<ServerInstanceEntity>()
                .eq(accountId != null && !accountId.isBlank(), ServerInstanceEntity::getAccountId, accountId)
                .eq(providerType != null && !providerType.isBlank(), ServerInstanceEntity::getProviderType, providerType)
                .eq(status != null && !status.isBlank(), ServerInstanceEntity::getStatus, status)
                .orderByAsc(ServerInstanceEntity::getName);

        Map<String, String> accountNames = new LinkedHashMap<>();
        for (CloudAccountEntity acc : accountMapper.selectList(null)) {
            accountNames.put(acc.getId(), acc.getName());
        }

        Map<String, String> credentialNames = new LinkedHashMap<>();
        for (SshCredentialEntity cred : sshCredentialMapper.selectList(null)) {
            credentialNames.put(cred.getId(), cred.getName());
        }
        Map<String, String> proxyNames = new LinkedHashMap<>();
        for (ProxyProfileEntity proxy : proxyProfileMapper.selectList(null)) {
            proxyNames.put(proxy.getId(), proxy.getName());
        }

        String keyword = q != null && !q.isBlank() ? q.trim().toLowerCase() : null;
        return serverMapper.selectList(wrapper).stream()
                .filter(s -> keyword == null
                        || containsIgnoreCase(s.getName(), keyword)
                        || containsIgnoreCase(s.getHostname(), keyword)
                        || containsIgnoreCase(s.getRemoteId(), keyword)
                        || containsIgnoreCase(s.getIpv4Public(), keyword)
                        || containsIgnoreCase(s.getIpv6Public(), keyword))
                .map(s -> toServerView(
                        s,
                        accountNames.getOrDefault(s.getAccountId(), s.getAccountId()),
                        s.getSshCredentialId() != null ? credentialNames.get(s.getSshCredentialId()) : null,
                        s.getSshProxyId() != null ? proxyNames.get(s.getSshProxyId()) : null
                ))
                .toList();
    }

    public ServerView executePowerAction(String serverId, PowerAction action, String userId, String clientIp) {
        ServerInstanceEntity existing = requireServer(serverId);
        CloudAccountEntity account = accountService.requireEntity(existing.getAccountId());
        ProviderContext ctx = accountService.buildProviderContext(account);
        CloudProviderSpi spi = providerRegistry.get(ctx.providerType());

        log.info("Executing server power action: serverId={}, remoteId={}, provider={}, action={}",
                serverId, existing.getRemoteId(), existing.getProviderType(), action.getValue());
        spi.executePowerAction(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion(), action);

        auditService.record(
                userId,
                "server.power",
                "server",
                existing.getRemoteId(),
                clientIp,
                Map.of("action", action.getValue(), "name", existing.getName(), "provider", existing.getProviderType())
        );

        try {
            SyncedServer refreshed = spi.refreshServer(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion());
            long now = System.currentTimeMillis();
            ServerInstanceEntity updated = toServerEntity(account, refreshed, now);
            updated.setId(existing.getId());
            copySshFields(existing, updated);
            serverMapper.updateById(updated);
            return buildSingleServerView(updated, account.getName());
        } catch (Exception ignored) {
            return buildSingleServerView(existing, account.getName());
        }
    }

    public ServerView refreshServer(String serverId) {
        ServerInstanceEntity existing = requireServer(serverId);
        CloudAccountEntity account = accountService.requireEntity(existing.getAccountId());
        ProviderContext ctx = accountService.buildProviderContext(account);
        CloudProviderSpi spi = providerRegistry.get(ctx.providerType());

        SyncedServer refreshed = spi.refreshServer(ctx, existing.getResourceKind(), existing.getRemoteId(), existing.getRegion());
        ServerInstanceEntity updated = toServerEntity(account, refreshed, System.currentTimeMillis());
        updated.setId(existing.getId());
        copySshFields(existing, updated);
        serverMapper.updateById(updated);
        return buildSingleServerView(updated, account.getName());
    }

    @Transactional
    public ServerView updateSshConfig(String serverId, ServerSshConfigRequest req, String userId, String clientIp) {
        ServerInstanceEntity existing = requireServer(serverId);
        CloudAccountEntity account = accountService.requireEntity(existing.getAccountId());

        int port = req.sshPort() != null ? req.sshPort() : 22;
        if (port < 1 || port > 65535) {
            throw new BizException(ErrorCode.BAD_REQUEST, "SSH port must be between 1 and 65535");
        }
        String username = trimToNull(req.sshUsername());
        if (username == null) {
            username = "root";
        }
        String hostOverride = trimToNull(req.sshHostOverride());
        String credentialId = trimToNull(req.sshCredentialId());
        if (credentialId != null && sshCredentialMapper.selectById(credentialId) == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Selected SSH credential not found");
        }
        String proxyId = trimToNull(req.sshProxyId());
        if (proxyId != null && proxyProfileMapper.selectById(proxyId) == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Selected SSH proxy not found");
        }
        String nextFingerprint = Boolean.TRUE.equals(req.resetHostKeyFingerprint())
                ? null
                : existing.getSshHostKeyFingerprint();

        serverMapper.update(
                null,
                new LambdaUpdateWrapper<ServerInstanceEntity>()
                        .eq(ServerInstanceEntity::getId, serverId)
                        .set(ServerInstanceEntity::getSshHostOverride, hostOverride)
                        .set(ServerInstanceEntity::getSshPort, port)
                        .set(ServerInstanceEntity::getSshUsername, username)
                        .set(ServerInstanceEntity::getSshCredentialId, credentialId)
                        .set(ServerInstanceEntity::getSshProxyId, proxyId)
                        .set(ServerInstanceEntity::getSshHostKeyFingerprint, nextFingerprint)
        );

        auditService.record(
                userId,
                "server.ssh_config_updated",
                "server",
                existing.getRemoteId(),
                clientIp,
                Map.of(
                        "serverName", existing.getName(),
                        "sshPort", port,
                        "sshUsername", username,
                        "hasCredential", credentialId != null,
                        "hasProxy", proxyId != null,
                        "fingerprintReset", Boolean.TRUE.equals(req.resetHostKeyFingerprint())
                )
        );
        return buildSingleServerView(requireServer(serverId), account.getName());
    }

    public void updateHostKeyFingerprint(String serverId, String fingerprint) {
        if (serverId == null || fingerprint == null || fingerprint.isBlank()) {
            return;
        }
        serverMapper.update(
                null,
                new LambdaUpdateWrapper<ServerInstanceEntity>()
                        .eq(ServerInstanceEntity::getId, serverId)
                        .set(ServerInstanceEntity::getSshHostKeyFingerprint, fingerprint)
        );
    }

    public SecurityGroupEntity toSecurityGroupEntity(CloudAccountEntity account, SyncedSecurityGroup sg, long now) {
        SecurityGroupEntity entity = new SecurityGroupEntity();
        entity.setId(UUID.randomUUID().toString());
        entity.setAccountId(account.getId());
        entity.setProviderType(account.getProviderType());
        entity.setResourceKind(sg.resourceKind());
        entity.setRemoteId(sg.remoteId());
        entity.setName(sg.name());
        entity.setRegion(sg.region());
        entity.setDescription(sg.description());
        entity.setDefaultInboundPolicy(sg.defaultInboundPolicy());
        entity.setDefaultOutboundPolicy(sg.defaultOutboundPolicy());
        entity.setRulesJson(writeJson(sg.rules()));
        entity.setBoundServerIdsJson(writeJson(sg.boundServerIds()));
        entity.setSyncedAt(now);
        return entity;
    }

    private ServerInstanceEntity toServerEntity(CloudAccountEntity account, SyncedServer s, long now) {
        String ipForGeo = s.ipv4Public() != null ? s.ipv4Public() : s.ipv6Public();
        String countryCode = ipForGeo != null ? geoIpService.lookupCountryCode(ipForGeo) : null;

        ServerInstanceEntity entity = new ServerInstanceEntity();
        entity.setId(UUID.randomUUID().toString());
        entity.setAccountId(account.getId());
        entity.setProviderType(account.getProviderType());
        entity.setResourceKind(s.resourceKind());
        entity.setRemoteId(s.remoteId());
        entity.setName(s.name());
        entity.setHostname(s.hostname());
        entity.setStatus(s.status());
        entity.setRegion(s.region());
        entity.setCpuCores(s.cpuCores());
        entity.setMemoryMib(s.memoryMib());
        entity.setDiskGib(s.diskGib());
        entity.setOsName(s.osName());
        entity.setIpv4Public(s.ipv4Public());
        entity.setIpv6Public(s.ipv6Public());
        entity.setIpv4Private(s.ipv4Private());
        entity.setCountryCode(countryCode);
        entity.setSecurityGroupIdsJson(writeJson(s.securityGroupIds()));
        entity.setExtJson(writeJson(s.ext()));
        entity.setSyncedAt(now);
        return entity;
    }

    private ServerView buildSingleServerView(ServerInstanceEntity s, String accountName) {
        String credName = null;
        if (s.getSshCredentialId() != null) {
            SshCredentialEntity cred = sshCredentialMapper.selectById(s.getSshCredentialId());
            credName = cred != null ? cred.getName() : null;
        }
        String proxyName = null;
        if (s.getSshProxyId() != null) {
            ProxyProfileEntity proxy = proxyProfileMapper.selectById(s.getSshProxyId());
            proxyName = proxy != null ? proxy.getName() : null;
        }
        return toServerView(s, accountName, credName, proxyName);
    }

    private ServerView toServerView(
            ServerInstanceEntity s,
            String accountName,
            String sshCredentialName,
            String sshProxyName
    ) {
        String primaryPublicIp = s.getIpv4Public() != null ? s.getIpv4Public() : s.getIpv6Public();
        String countryCode = s.getCountryCode() != null ? s.getCountryCode() : geoIpService.lookupCountryCode(primaryPublicIp);
        int port = s.getSshPort() != null && s.getSshPort() > 0 ? s.getSshPort() : 22;
        String username = s.getSshUsername() != null && !s.getSshUsername().isBlank() ? s.getSshUsername() : "root";
        boolean sshConfigured = s.getSshCredentialId() != null && !s.getSshCredentialId().isBlank()
                && ((s.getSshHostOverride() != null && !s.getSshHostOverride().isBlank()) || primaryPublicIp != null);
        return new ServerView(
                s.getId(),
                s.getAccountId(),
                accountName,
                s.getProviderType(),
                s.getResourceKind(),
                s.getRemoteId(),
                s.getName(),
                s.getHostname(),
                s.getStatus(),
                s.getRegion(),
                s.getCpuCores(),
                s.getMemoryMib(),
                s.getDiskGib(),
                s.getOsName(),
                s.getIpv4Public(),
                s.getIpv6Public(),
                s.getIpv4Private(),
                countryCode,
                readStringList(s.getSecurityGroupIdsJson()),
                s.getSyncedAt(),
                s.getSshHostOverride(),
                port,
                username,
                s.getSshCredentialId(),
                sshCredentialName,
                s.getSshProxyId(),
                sshProxyName,
                s.getSshHostKeyFingerprint(),
                sshConfigured
        );
    }

    private void copySshFields(ServerInstanceEntity source, ServerInstanceEntity target) {
        target.setSshHostOverride(source.getSshHostOverride());
        target.setSshPort(source.getSshPort() != null && source.getSshPort() > 0 ? source.getSshPort() : 22);
        target.setSshUsername(source.getSshUsername() != null && !source.getSshUsername().isBlank() ? source.getSshUsername() : "root");
        target.setSshCredentialId(source.getSshCredentialId());
        target.setSshProxyId(source.getSshProxyId());
        target.setSshHostKeyFingerprint(source.getSshHostKeyFingerprint());
    }

    public ServerInstanceEntity requireServer(String id) {
        ServerInstanceEntity entity = serverMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Server instance not found");
        }
        return entity;
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private boolean containsIgnoreCase(String field, String keyword) {
        return field != null && field.toLowerCase().contains(keyword);
    }

    private String writeJson(Object obj) {
        if (obj == null) return "[]";
        try {
            return objectMapper.writeValueAsString(obj);
        } catch (JsonProcessingException e) {
            return "[]";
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

    public record AccountSyncSummary(
            String accountId,
            String accountName,
            int serversCount,
            int securityGroupsCount,
            long syncedAt
    ) {
    }

    public record ServerSshConfigRequest(
            String sshHostOverride,
            Integer sshPort,
            String sshUsername,
            String sshCredentialId,
            String sshProxyId,
            Boolean resetHostKeyFingerprint
    ) {
    }

    public record ServerView(
            String id,
            String accountId,
            String accountName,
            String providerType,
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
            String countryCode,
            List<String> securityGroupIds,
            long syncedAt,
            String sshHostOverride,
            int sshPort,
            String sshUsername,
            String sshCredentialId,
            String sshCredentialName,
            String sshProxyId,
            String sshProxyName,
            String sshHostKeyFingerprint,
            boolean sshConfigured
    ) {
    }
}
