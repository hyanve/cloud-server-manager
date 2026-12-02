package com.cloudserver.manager.account;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.cloudserver.manager.account.entity.CloudAccountEntity;
import com.cloudserver.manager.account.mapper.CloudAccountMapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.provider.CloudProviderSpi;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderRegistry;
import com.cloudserver.manager.provider.ProviderType;
import com.cloudserver.manager.provider.RegionOption;
import com.cloudserver.manager.provider.gcp.GcpServiceAccountParser;
import com.cloudserver.manager.proxy.ProxyService;
import com.cloudserver.manager.vault.VaultService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class CloudAccountService {

    private final CloudAccountMapper accountMapper;
    private final VaultService vaultService;
    private final ProxyService proxyService;
    private final ProviderRegistry providerRegistry;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public CloudAccountService(
            CloudAccountMapper accountMapper,
            VaultService vaultService,
            ProxyService proxyService,
            ProviderRegistry providerRegistry,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.accountMapper = accountMapper;
        this.vaultService = vaultService;
        this.proxyService = proxyService;
        this.providerRegistry = providerRegistry;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    public List<CloudAccountView> listAll() {
        List<CloudAccountEntity> entities = accountMapper.selectList(
                new LambdaQueryWrapper<CloudAccountEntity>()
                        .orderByDesc(CloudAccountEntity::getCreatedAt)
        );
        Map<String, String> proxyNames = new LinkedHashMap<>();
        for (var p : proxyService.listAll()) {
            proxyNames.put(p.id(), p.name());
        }
        return entities.stream().map(e -> toView(e, proxyNames.get(e.getProxyId()))).toList();
    }

    public CloudAccountView create(SaveAccountRequest req, String userId, String clientIp) {
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, null);

        ProviderType providerType = ProviderType.fromValue(req.providerType());
        String proxyId = resolveProxyId(providerType, req.proxyId());

        Map<String, String> credentials = normalizeAndValidateCredentials(providerType, req, null);
        Map<String, Object> scope = normalizeAndValidateScope(providerType, req, credentials);

        String id = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();

        CloudAccountEntity entity = new CloudAccountEntity();
        entity.setId(id);
        entity.setName(cleanName);
        entity.setProviderType(providerType.getValue());
        entity.setProxyId(proxyId);
        entity.setCredentialsEnc(encryptCredentials(id, credentials));
        entity.setScopeJson(serializeMap(scope));
        entity.setEnabled(req.enabled() == null || req.enabled());
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        accountMapper.insert(entity);

        auditService.record(
                userId,
                "account.created",
                "cloud_account",
                id,
                clientIp,
                Map.of("name", cleanName, "provider", providerType.getValue())
        );

        return toView(entity, resolveProxyName(proxyId));
    }

    public CloudAccountView update(String id, SaveAccountRequest req, String userId, String clientIp) {
        CloudAccountEntity existing = requireEntity(id);
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, id);

        ProviderType providerType = ProviderType.fromValue(existing.getProviderType());
        String proxyId = resolveProxyId(providerType, req.proxyId());
        Map<String, String> existingCreds = decryptCredentials(existing);
        Map<String, String> nextCreds = normalizeAndValidateCredentials(providerType, req, existingCreds);
        Map<String, Object> scope = normalizeAndValidateScope(providerType, req, nextCreds);

        long now = System.currentTimeMillis();
        boolean nextEnabled = req.enabled() != null ? req.enabled() : Boolean.TRUE.equals(existing.getEnabled());

        accountMapper.update(
                null,
                new LambdaUpdateWrapper<CloudAccountEntity>()
                        .eq(CloudAccountEntity::getId, id)
                        .set(CloudAccountEntity::getName, cleanName)
                        .set(CloudAccountEntity::getProxyId, proxyId)
                        .set(CloudAccountEntity::getCredentialsEnc, encryptCredentials(id, nextCreds))
                        .set(CloudAccountEntity::getScopeJson, serializeMap(scope))
                        .set(CloudAccountEntity::getEnabled, nextEnabled)
                        .set(CloudAccountEntity::getUpdatedAt, now)
        );

        auditService.record(
                userId,
                "account.updated",
                "cloud_account",
                id,
                clientIp,
                Map.of("name", cleanName, "provider", providerType.getValue())
        );

        return toView(requireEntity(id), resolveProxyName(proxyId));
    }

    public void delete(String id, String userId, String clientIp) {
        CloudAccountEntity existing = requireEntity(id);
        accountMapper.deleteById(id);
        auditService.record(
                userId,
                "account.deleted",
                "cloud_account",
                id,
                clientIp,
                Map.of("name", existing.getName(), "provider", existing.getProviderType())
        );
    }

    public CredentialTestResult testSaved(String id) {
        ProviderContext ctx = buildProviderContext(requireEntity(id));
        CloudProviderSpi spi = providerRegistry.get(ctx.providerType());
        try {
            String summary = spi.validateCredentials(ctx);
            return new CredentialTestResult(true, summary);
        } catch (BizException e) {
            return new CredentialTestResult(false, e.getMessage());
        }
    }

    public CredentialTestResult testDraft(SaveAccountRequest req) {
        ProviderType providerType = ProviderType.fromValue(req.providerType());
        String proxyId = resolveProxyId(providerType, req.proxyId());
        Map<String, String> existingCreds = null;
        if (req.accountId() != null && !req.accountId().isBlank()) {
            existingCreds = decryptCredentials(requireEntity(req.accountId()));
        }
        Map<String, String> creds = normalizeAndValidateCredentials(providerType, req, existingCreds);
        Map<String, Object> scope = normalizeAndValidateScope(providerType, req, creds);

        ProviderContext ctx = new ProviderContext("draft", providerType, proxyId, creds, scope);
        CloudProviderSpi spi = providerRegistry.get(providerType);
        try {
            String summary = spi.validateCredentials(ctx);
            return new CredentialTestResult(true, summary);
        } catch (BizException e) {
            return new CredentialTestResult(false, e.getMessage());
        }
    }

    public List<RegionOption> listAliyunRegions(AliyunRegionsRequest req) {
        Map<String, String> existingCreds = null;
        if (req.accountId() != null && !req.accountId().isBlank()) {
            existingCreds = decryptCredentials(requireEntity(req.accountId()));
        }
        String akId = nonBlankOrFallback(req.accessKeyId(), existingCreds != null ? existingCreds.get("accessKeyId") : null);
        String akSecret = nonBlankOrFallback(req.accessKeySecret(), existingCreds != null ? existingCreds.get("accessKeySecret") : null);
        if (akId == null || akSecret == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "AccessKeyId and AccessKeySecret are required");
        }
        ProviderContext ctx = new ProviderContext(
                "regions-query",
                ProviderType.ALIYUN_ECS,
                null,
                Map.of("accessKeyId", akId, "accessKeySecret", akSecret),
                Map.of()
        );
        return providerRegistry.get(ProviderType.ALIYUN_ECS).listRegions(ctx);
    }

    public CloudAccountEntity requireEntity(String id) {
        CloudAccountEntity entity = accountMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Cloud account not found: " + id);
        }
        return entity;
    }

    public ProviderContext buildProviderContext(CloudAccountEntity entity) {
        ProviderType providerType = ProviderType.fromValue(entity.getProviderType());
        Map<String, String> creds = decryptCredentials(entity);
        Map<String, Object> scope = parseScope(entity.getScopeJson());
        String proxyId = supportsProxy(providerType) ? entity.getProxyId() : null;
        return new ProviderContext(entity.getId(), providerType, proxyId, creds, scope);
    }

    private static boolean supportsProxy(ProviderType type) {
        return type == ProviderType.PH24 || type == ProviderType.GCP;
    }

    private String resolveProxyId(ProviderType type, String proxyId) {
        if (!supportsProxy(type) || proxyId == null || proxyId.isBlank()) {
            return null;
        }
        // Validate proxy exists
        proxyService.resolveEnabledProxySpec(proxyId);
        return proxyId.trim();
    }

    private String resolveProxyName(String proxyId) {
        if (proxyId == null) return null;
        return proxyService.listAll().stream()
                .filter(p -> p.id().equals(proxyId))
                .map(p -> p.name())
                .findFirst()
                .orElse(null);
    }

    private Map<String, String> normalizeAndValidateCredentials(
            ProviderType type,
            SaveAccountRequest req,
            Map<String, String> existing
    ) {
        if (type == ProviderType.PH24) {
            String token = nonBlankOrFallback(req.apiToken(), existing != null ? existing.get("apiToken") : null);
            if (token == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "ph24 API Token is required");
            }
            return Map.of("apiToken", token);
        }

        if (type == ProviderType.GCP) {
            if (req.serviceAccountJson() != null && !req.serviceAccountJson().isBlank()) {
                var parsed = GcpServiceAccountParser.parse(objectMapper, req.serviceAccountJson());
                Map<String, String> map = new LinkedHashMap<>();
                map.put("clientEmail", parsed.clientEmail());
                map.put("privateKey", parsed.privateKey());
                if (parsed.privateKeyId() != null) {
                    map.put("privateKeyId", parsed.privateKeyId());
                }
                map.put("tokenUri", parsed.tokenUri());
                if (parsed.projectId() != null) {
                    map.put("jsonProjectId", parsed.projectId());
                }
                return map;
            }
            if (existing != null
                    && existing.get("clientEmail") != null && !existing.get("clientEmail").isBlank()
                    && existing.get("privateKey") != null && !existing.get("privateKey").isBlank()) {
                return existing;
            }
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Service Account JSON is required");
        }

        String akId = nonBlankOrFallback(req.accessKeyId(), existing != null ? existing.get("accessKeyId") : null);
        String akSecret = nonBlankOrFallback(req.accessKeySecret(), existing != null ? existing.get("accessKeySecret") : null);
        if (akId == null || akSecret == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Aliyun AccessKeyId and AccessKeySecret are required");
        }
        return Map.of("accessKeyId", akId, "accessKeySecret", akSecret);
    }

    private Map<String, Object> normalizeAndValidateScope(
            ProviderType type,
            SaveAccountRequest req,
            Map<String, String> credentials
    ) {
        if (type == ProviderType.PH24) {
            if (req.projectId() == null || req.projectId().isBlank()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "ph24 Project ID (prj_...) is required");
            }
            return Map.of("projectId", req.projectId().trim());
        }
        if (type == ProviderType.GCP) {
            String projectId = nonBlankOrFallback(
                    req.projectId(),
                    credentials != null ? credentials.get("jsonProjectId") : null
            );
            if (projectId == null) {
                throw new BizException(
                        ErrorCode.BAD_REQUEST,
                        "GCP Project ID is required (either in Service Account JSON or Project ID field)"
                );
            }
            return Map.of("projectId", projectId);
        }
        List<String> regions = req.regions() != null
                ? req.regions().stream().map(String::trim).filter(s -> !s.isEmpty()).distinct().toList()
                : List.of("cn-hangzhou");
        if (regions.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Please select at least one Aliyun region");
        }
        return Map.of("regions", regions);
    }

    private String nonBlankOrFallback(String input, String fallback) {
        if (input != null && !input.isBlank()) {
            return input.trim();
        }
        return fallback;
    }

    private byte[] encryptCredentials(String accountId, Map<String, String> creds) {
        try {
            String json = objectMapper.writeValueAsString(creds);
            return vaultService.encryptString("cloud_accounts:" + accountId + ":credentials", json);
        } catch (JsonProcessingException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "Failed to serialize credentials");
        }
    }

    private Map<String, String> decryptCredentials(CloudAccountEntity entity) {
        String json = vaultService.decryptString("cloud_accounts:" + entity.getId() + ":credentials", entity.getCredentialsEnc());
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "Corrupted account credentials");
        }
    }

    private String serializeMap(Map<String, Object> map) {
        try {
            return objectMapper.writeValueAsString(map);
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }

    private Map<String, Object> parseScope(String json) {
        if (json == null || json.isBlank()) return Collections.emptyMap();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return Collections.emptyMap();
        }
    }

    private CloudAccountView toView(CloudAccountEntity entity, String proxyName) {
        Map<String, Object> scope = parseScope(entity.getScopeJson());
        String maskedIdentifier = null;
        if (vaultService.isUnsealed() && entity.getCredentialsEnc() != null) {
            Map<String, String> creds = decryptCredentials(entity);
            if ("aliyun_ecs".equals(entity.getProviderType())) {
                maskedIdentifier = maskMiddle(creds.get("accessKeyId"));
            } else if ("gcp".equals(entity.getProviderType())) {
                maskedIdentifier = maskEmail(creds.get("clientEmail"));
            } else {
                maskedIdentifier = maskPrefix(creds.get("apiToken"));
            }
        }
        return new CloudAccountView(
                entity.getId(),
                entity.getName(),
                entity.getProviderType(),
                entity.getProxyId(),
                proxyName,
                maskedIdentifier,
                scope,
                Boolean.TRUE.equals(entity.getEnabled()),
                entity.getLastSyncStatus(),
                entity.getLastSyncError(),
                entity.getLastSyncedAt(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }

    private String maskMiddle(String val) {
        if (val == null || val.length() <= 8) return "****";
        return val.substring(0, 4) + "****" + val.substring(val.length() - 4);
    }

    private String maskPrefix(String val) {
        if (val == null || val.length() <= 8) return "****";
        return val.substring(0, 8) + "****";
    }

    private String maskEmail(String email) {
        if (email == null || email.isBlank()) return "****";
        int at = email.indexOf('@');
        if (at <= 0) return maskPrefix(email);
        String local = email.substring(0, at);
        String domain = email.substring(at);
        String prefix = local.length() <= 4 ? local : local.substring(0, 4);
        return prefix + "****" + domain;
    }

    private void ensureUniqueName(String name, String excludeId) {
        LambdaQueryWrapper<CloudAccountEntity> wrapper = new LambdaQueryWrapper<CloudAccountEntity>()
                .eq(CloudAccountEntity::getName, name);
        if (excludeId != null) {
            wrapper.ne(CloudAccountEntity::getId, excludeId);
        }
        if (accountMapper.selectCount(wrapper) > 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Cloud account name already exists: " + name);
        }
    }

    public record SaveAccountRequest(
            String accountId,
            String name,
            String providerType,
            String proxyId,
            String projectId,
            String apiToken,
            String accessKeyId,
            String accessKeySecret,
            String serviceAccountJson,
            List<String> regions,
            Boolean enabled
    ) {
    }

    public record AliyunRegionsRequest(
            String accountId,
            String accessKeyId,
            String accessKeySecret
    ) {
    }

    public record CloudAccountView(
            String id,
            String name,
            String providerType,
            String proxyId,
            String proxyName,
            String maskedCredential,
            Map<String, Object> scope,
            boolean enabled,
            String lastSyncStatus,
            String lastSyncError,
            Long lastSyncedAt,
            Long createdAt,
            Long updatedAt
    ) {
    }

    public record CredentialTestResult(boolean valid, String message) {
    }
}
