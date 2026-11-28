package com.cloudserver.manager.proxy;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.compute.entity.ServerInstanceEntity;
import com.cloudserver.manager.compute.mapper.ServerInstanceMapper;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.network.GeoIpService;
import com.cloudserver.manager.proxy.entity.ProxyProfileEntity;
import com.cloudserver.manager.proxy.mapper.ProxyProfileMapper;
import com.cloudserver.manager.vault.VaultService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import reactor.netty.http.client.HttpClient;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class ProxyService {

    private static final Pattern IP_EXTRACT_PATTERN = Pattern.compile(
            "((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}|[0-9a-fA-F:]{3,39})"
    );

    private final ProxyProfileMapper proxyMapper;
    private final ServerInstanceMapper serverInstanceMapper;
    private final VaultService vaultService;
    private final ProxyHttpClientFactory clientFactory;
    private final GeoIpService geoIpService;
    private final AuditService auditService;
    private final CsmProperties properties;
    private final ObjectMapper objectMapper;

    public ProxyService(
            ProxyProfileMapper proxyMapper,
            ServerInstanceMapper serverInstanceMapper,
            VaultService vaultService,
            ProxyHttpClientFactory clientFactory,
            GeoIpService geoIpService,
            AuditService auditService,
            CsmProperties properties,
            ObjectMapper objectMapper
    ) {
        this.proxyMapper = proxyMapper;
        this.serverInstanceMapper = serverInstanceMapper;
        this.vaultService = vaultService;
        this.clientFactory = clientFactory;
        this.geoIpService = geoIpService;
        this.auditService = auditService;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    public List<ProxyProfileView> listAll() {
        List<ProxyProfileEntity> entities = proxyMapper.selectList(
                new LambdaQueryWrapper<ProxyProfileEntity>()
                        .orderByDesc(ProxyProfileEntity::getCreatedAt)
        );
        return entities.stream().map(this::toView).toList();
    }

    public ProxyProfileView create(ProxySaveRequest req, String userId, String clientIp) {
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, null);

        ProxyType type = ProxyType.fromValue(req.type());
        String cleanHost = req.host().trim();
        validatePort(req.port());

        long now = System.currentTimeMillis();
        String id = UUID.randomUUID().toString();

        ProxyAuthPayload authPayload = buildAuthForCreate(req.username(), req.password());
        byte[] authEnc = authPayload != null ? encryptAuth(id, authPayload) : null;

        ProxyProfileEntity entity = new ProxyProfileEntity();
        entity.setId(id);
        entity.setName(cleanName);
        entity.setType(type.getValue());
        entity.setHost(cleanHost);
        entity.setPort(req.port());
        entity.setHasAuth(authEnc != null);
        entity.setAuthEnc(authEnc);
        entity.setEnabled(req.enabled() == null || req.enabled());
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        proxyMapper.insert(entity);

        auditService.record(
                userId,
                "proxy.created",
                "proxy",
                id,
                clientIp,
                Map.of("name", cleanName, "type", type.getValue(), "host", cleanHost, "port", req.port())
        );
        return toView(entity);
    }

    public ProxyProfileView update(String id, ProxySaveRequest req, String userId, String clientIp) {
        ProxyProfileEntity existing = requireEntity(id);
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, id);

        ProxyType type = ProxyType.fromValue(req.type());
        String cleanHost = req.host().trim();
        validatePort(req.port());

        boolean hasAuth = Boolean.TRUE.equals(existing.getHasAuth());
        byte[] authEnc = existing.getAuthEnc();

        if (Boolean.TRUE.equals(req.clearAuth())) {
            hasAuth = false;
            authEnc = null;
        } else if (req.password() != null && !req.password().isEmpty()) {
            if (req.username() == null || req.username().isBlank()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Proxy username is required when password is set");
            }
            authEnc = encryptAuth(id, new ProxyAuthPayload(req.username().trim(), req.password()));
            hasAuth = true;
        } else if (req.username() != null && !req.username().isBlank() && hasAuth) {
            ProxyAuthPayload prev = decryptAuth(existing);
            if (prev != null) {
                authEnc = encryptAuth(id, new ProxyAuthPayload(req.username().trim(), prev.password()));
            }
        }

        long now = System.currentTimeMillis();
        boolean nextEnabled = req.enabled() != null ? req.enabled() : Boolean.TRUE.equals(existing.getEnabled());

        proxyMapper.update(
                null,
                new LambdaUpdateWrapper<ProxyProfileEntity>()
                        .eq(ProxyProfileEntity::getId, id)
                        .set(ProxyProfileEntity::getName, cleanName)
                        .set(ProxyProfileEntity::getType, type.getValue())
                        .set(ProxyProfileEntity::getHost, cleanHost)
                        .set(ProxyProfileEntity::getPort, req.port())
                        .set(ProxyProfileEntity::getHasAuth, hasAuth)
                        .set(ProxyProfileEntity::getAuthEnc, authEnc)
                        .set(ProxyProfileEntity::getEnabled, nextEnabled)
                        .set(ProxyProfileEntity::getUpdatedAt, now)
        );

        clientFactory.evict(id);
        auditService.record(
                userId,
                "proxy.updated",
                "proxy",
                id,
                clientIp,
                Map.of("name", cleanName, "type", type.getValue(), "host", cleanHost, "port", req.port())
        );

        return toView(requireEntity(id));
    }

    public ProxyProfileView toggle(String id, boolean enabled, String userId, String clientIp) {
        ProxyProfileEntity existing = requireEntity(id);
        long now = System.currentTimeMillis();
        proxyMapper.update(
                null,
                new LambdaUpdateWrapper<ProxyProfileEntity>()
                        .eq(ProxyProfileEntity::getId, id)
                        .set(ProxyProfileEntity::getEnabled, enabled)
                        .set(ProxyProfileEntity::getUpdatedAt, now)
        );
        if (!enabled) {
            clientFactory.evict(id);
        }
        auditService.record(
                userId,
                "proxy.toggled",
                "proxy",
                id,
                clientIp,
                Map.of("name", existing.getName(), "enabled", enabled)
        );
        return toView(requireEntity(id));
    }

    public void delete(String id, String userId, String clientIp) {
        ProxyProfileEntity existing = requireEntity(id);
        serverInstanceMapper.update(
                null,
                new LambdaUpdateWrapper<ServerInstanceEntity>()
                        .eq(ServerInstanceEntity::getSshProxyId, id)
                        .set(ServerInstanceEntity::getSshProxyId, null)
        );
        proxyMapper.deleteById(id);
        clientFactory.evict(id);
        auditService.record(
                userId,
                "proxy.deleted",
                "proxy",
                id,
                clientIp,
                Map.of("name", existing.getName())
        );
    }

    public DecryptedProxySpec resolveEnabledProxySpec(String proxyId) {
        if (proxyId == null || proxyId.isBlank()) {
            return null;
        }
        ProxyProfileEntity entity = requireEntity(proxyId);
        if (!Boolean.TRUE.equals(entity.getEnabled())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Bound proxy is disabled: " + entity.getName());
        }
        return toDecryptedSpec(entity);
    }

    public HttpClient getHttpClient(String proxyId) {
        if (proxyId == null || proxyId.isBlank()) {
            return clientFactory.getDirectClient();
        }
        return clientFactory.getOrCreateClient(resolveEnabledProxySpec(proxyId));
    }

    public ProxyTestResult testSavedProxy(String id, String customTestUrl, String userId, String clientIp) {
        ProxyProfileEntity entity = requireEntity(id);
        DecryptedProxySpec spec = toDecryptedSpec(entity);
        ProxyTestResult result = runConnectivityTest(spec, customTestUrl);

        long now = System.currentTimeMillis();
        proxyMapper.update(
                null,
                new LambdaUpdateWrapper<ProxyProfileEntity>()
                        .eq(ProxyProfileEntity::getId, id)
                        .set(ProxyProfileEntity::getLastTestStatus, result.reachable() ? "SUCCESS" : "FAILED")
                        .set(ProxyProfileEntity::getLastTestLatencyMs, result.latencyMs())
                        .set(ProxyProfileEntity::getLastExitIp, result.exitIp())
                        .set(ProxyProfileEntity::getLastExitCountry, result.exitCountryCode())
                        .set(ProxyProfileEntity::getLastTestError, result.errorMessage())
                        .set(ProxyProfileEntity::getLastTestedAt, now)
                        .set(ProxyProfileEntity::getUpdatedAt, now)
        );

        auditService.record(
                userId,
                "proxy.tested",
                "proxy",
                id,
                clientIp,
                Map.of(
                        "name", entity.getName(),
                        "reachable", result.reachable(),
                        "latencyMs", result.latencyMs() != null ? result.latencyMs() : -1L
                )
        );
        return result;
    }

    public ProxyTestResult testDraftProxy(ProxyTestDraftRequest req) {
        ProxyType type = ProxyType.fromValue(req.type());
        String host = req.host().trim();
        validatePort(req.port());

        String username = req.username() != null && !req.username().isBlank() ? req.username().trim() : null;
        String password = req.password() != null && !req.password().isEmpty() ? req.password() : null;

        if (!Boolean.TRUE.equals(req.clearAuth()) && password == null && req.proxyId() != null && !req.proxyId().isBlank()) {
            ProxyProfileEntity existing = proxyMapper.selectById(req.proxyId());
            if (existing != null && Boolean.TRUE.equals(existing.getHasAuth())) {
                ProxyAuthPayload stored = decryptAuth(existing);
                if (stored != null) {
                    if (username == null) {
                        username = stored.username();
                    }
                    password = stored.password();
                }
            }
        }

        DecryptedProxySpec spec = new DecryptedProxySpec(
                "draft",
                type,
                host,
                req.port(),
                username,
                password
        );
        return runConnectivityTest(spec, req.testUrl());
    }

    private ProxyTestResult runConnectivityTest(DecryptedProxySpec spec, String customTestUrl) {
        List<String> urls = resolveTestUrls(customTestUrl);
        String lastError = null;

        for (String targetUrl : urls) {
            long startNs = System.nanoTime();
            try {
                ProxyHttpClientFactory.ProxyHttpResponse resp = clientFactory.executeEphemeral(
                        spec,
                        "GET",
                        targetUrl,
                        Map.of("Accept", "application/json, text/plain"),
                        null
                );
                long latencyMs = Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);
                if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                    String exitIp = extractIp(resp.bodyString());
                    GeoIpService.GeoIpInfo geo = exitIp != null ? geoIpService.lookup(exitIp) : null;
                    return new ProxyTestResult(
                            true,
                            latencyMs,
                            exitIp,
                            geo != null ? geo.countryCode() : null,
                            geo != null ? geo.countryNameZh() : null,
                            targetUrl,
                            null
                    );
                }
                lastError = "HTTP " + resp.statusCode() + " from " + targetUrl;
            } catch (Exception e) {
                lastError = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            }
        }

        return new ProxyTestResult(false, null, null, null, null, urls.get(0), lastError);
    }

    private List<String> resolveTestUrls(String customTestUrl) {
        if (customTestUrl != null && !customTestUrl.isBlank()) {
            String trimmed = customTestUrl.trim();
            if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Test URL must start with http:// or https://");
            }
            return List.of(trimmed);
        }
        List<String> configured = properties.getNetwork().getProxyTestUrls();
        if (configured == null || configured.isEmpty()) {
            return List.of("https://api.ipify.org?format=json");
        }
        return new ArrayList<>(configured);
    }

    private String extractIp(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        String trimmed = body.trim();
        if (trimmed.startsWith("{")) {
            try {
                JsonNode node = objectMapper.readTree(trimmed);
                if (node.hasNonNull("ip")) {
                    return node.get("ip").asText().trim();
                }
            } catch (JsonProcessingException ignored) {
            }
        }
        Matcher matcher = IP_EXTRACT_PATTERN.matcher(trimmed);
        return matcher.find() ? matcher.group(1) : null;
    }

    private DecryptedProxySpec toDecryptedSpec(ProxyProfileEntity entity) {
        ProxyAuthPayload auth = Boolean.TRUE.equals(entity.getHasAuth()) ? decryptAuth(entity) : null;
        return new DecryptedProxySpec(
                entity.getId(),
                ProxyType.fromValue(entity.getType()),
                entity.getHost(),
                entity.getPort(),
                auth != null ? auth.username() : null,
                auth != null ? auth.password() : null
        );
    }

    private ProxyProfileView toView(ProxyProfileEntity entity) {
        String username = null;
        if (Boolean.TRUE.equals(entity.getHasAuth()) && vaultService.isUnsealed()) {
            ProxyAuthPayload auth = decryptAuth(entity);
            username = auth != null ? auth.username() : null;
        }
        String country = entity.getLastExitCountry();
        if (country == null && entity.getLastExitIp() != null) {
            country = geoIpService.lookupCountryCode(entity.getLastExitIp());
        }
        return new ProxyProfileView(
                entity.getId(),
                entity.getName(),
                entity.getType(),
                entity.getHost(),
                entity.getPort(),
                Boolean.TRUE.equals(entity.getHasAuth()),
                username,
                Boolean.TRUE.equals(entity.getEnabled()),
                entity.getLastTestStatus(),
                entity.getLastTestLatencyMs(),
                entity.getLastExitIp(),
                country,
                entity.getLastTestError(),
                entity.getLastTestedAt(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }

    private ProxyAuthPayload buildAuthForCreate(String username, String password) {
        boolean hasUser = username != null && !username.isBlank();
        boolean hasPass = password != null && !password.isEmpty();
        if (!hasUser && !hasPass) {
            return null;
        }
        if (!hasUser || !hasPass) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Both proxy username and password must be provided together");
        }
        return new ProxyAuthPayload(username.trim(), password);
    }

    private byte[] encryptAuth(String proxyId, ProxyAuthPayload payload) {
        try {
            String json = objectMapper.writeValueAsString(payload);
            return vaultService.encryptString("proxy_profiles:" + proxyId + ":auth", json);
        } catch (JsonProcessingException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "Failed to serialize proxy auth");
        }
    }

    private ProxyAuthPayload decryptAuth(ProxyProfileEntity entity) {
        if (entity.getAuthEnc() == null) {
            return null;
        }
        String json = vaultService.decryptString("proxy_profiles:" + entity.getId() + ":auth", entity.getAuthEnc());
        try {
            return objectMapper.readValue(json, ProxyAuthPayload.class);
        } catch (JsonProcessingException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "Corrupted proxy auth payload");
        }
    }

    private ProxyProfileEntity requireEntity(String id) {
        ProxyProfileEntity entity = proxyMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Proxy profile not found");
        }
        return entity;
    }

    private void ensureUniqueName(String name, String excludeId) {
        LambdaQueryWrapper<ProxyProfileEntity> wrapper = new LambdaQueryWrapper<ProxyProfileEntity>()
                .eq(ProxyProfileEntity::getName, name);
        if (excludeId != null) {
            wrapper.ne(ProxyProfileEntity::getId, excludeId);
        }
        if (proxyMapper.selectCount(wrapper) > 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Proxy profile name already exists: " + name);
        }
    }

    private void validatePort(Integer port) {
        if (port == null || port < 1 || port > 65535) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Port must be between 1 and 65535");
        }
    }

    private record ProxyAuthPayload(String username, String password) {
    }

    public record ProxySaveRequest(
            String name,
            String type,
            String host,
            Integer port,
            String username,
            String password,
            Boolean clearAuth,
            Boolean enabled
    ) {
    }

    public record ProxyTestDraftRequest(
            String proxyId,
            String type,
            String host,
            Integer port,
            String username,
            String password,
            Boolean clearAuth,
            String testUrl
    ) {
    }

    public record ProxyProfileView(
            String id,
            String name,
            String type,
            String host,
            int port,
            boolean hasAuth,
            String username,
            boolean enabled,
            String lastTestStatus,
            Long lastTestLatencyMs,
            String lastExitIp,
            String lastExitCountry,
            String lastTestError,
            Long lastTestedAt,
            Long createdAt,
            Long updatedAt
    ) {
    }

    public record ProxyTestResult(
            boolean reachable,
            Long latencyMs,
            String exitIp,
            String exitCountryCode,
            String exitCountryName,
            String testedUrl,
            String errorMessage
    ) {
    }
}
