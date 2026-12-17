package com.cloudserver.manager.auth;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.cloudserver.manager.auth.entity.UserEntity;
import com.cloudserver.manager.auth.entity.UserSessionEntity;
import com.cloudserver.manager.auth.mapper.UserMapper;
import com.cloudserver.manager.auth.mapper.UserSessionMapper;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.network.GeoIpService;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

@Service
public class SessionService {

    private final UserSessionMapper sessionMapper;
    private final UserMapper userMapper;
    private final CsmProperties properties;
    private final GeoIpService geoIpService;
    private final SecureRandom secureRandom = new SecureRandom();

    public SessionService(
            UserSessionMapper sessionMapper,
            UserMapper userMapper,
            CsmProperties properties,
            GeoIpService geoIpService
    ) {
        this.sessionMapper = sessionMapper;
        this.userMapper = userMapper;
        this.properties = properties;
        this.geoIpService = geoIpService;
    }

    public CreatedSession createSession(String userId, String clientType, String deviceName, String ipAddress) {
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        String rawToken = "csm_" + Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
        String tokenHash = sha256Hex(rawToken);

        long now = System.currentTimeMillis();
        long expiresAt = now + (properties.getAuth().getSessionTtlHours() * 3600_000L);

        UserSessionEntity entity = new UserSessionEntity();
        entity.setId(UUID.randomUUID().toString());
        entity.setUserId(userId);
        entity.setTokenHash(tokenHash);
        entity.setClientType(clientType == null || clientType.isBlank() ? "web" : clientType.trim());
        entity.setDeviceName(deviceName == null || deviceName.isBlank() ? "Web Browser" : deviceName.trim());
        entity.setIpAddress(ipAddress);
        entity.setCountryCode(geoIpService.lookupCountryCode(ipAddress));
        entity.setExpiresAt(expiresAt);
        entity.setLastActiveAt(now);
        entity.setCreatedAt(now);
        sessionMapper.insert(entity);

        return new CreatedSession(entity.getId(), rawToken, expiresAt);
    }

    public AuthenticatedSession validateToken(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return null;
        }
        String tokenHash = sha256Hex(rawToken);
        UserSessionEntity session = sessionMapper.selectOne(
                new LambdaQueryWrapper<UserSessionEntity>()
                        .eq(UserSessionEntity::getTokenHash, tokenHash)
        );
        if (session == null) {
            return null;
        }
        long now = System.currentTimeMillis();
        if (session.getExpiresAt() < now) {
            sessionMapper.deleteById(session.getId());
            return null;
        }
        UserEntity user = userMapper.selectById(session.getUserId());
        if (user == null || !Boolean.TRUE.equals(user.getSetupCompleted())) {
            return null;
        }

        if (now - session.getLastActiveAt() > 60_000L) {
            UserSessionEntity update = new UserSessionEntity();
            update.setId(session.getId());
            update.setLastActiveAt(now);
            sessionMapper.updateById(update);
        }

        return new AuthenticatedSession(session.getId(), user.getId(), user.getUsername());
    }

    public List<UserSessionEntity> listActiveSessions(String userId) {
        long now = System.currentTimeMillis();
        return sessionMapper.selectList(
                new LambdaQueryWrapper<UserSessionEntity>()
                        .eq(UserSessionEntity::getUserId, userId)
                        .gt(UserSessionEntity::getExpiresAt, now)
                        .orderByDesc(UserSessionEntity::getLastActiveAt)
        );
    }

    public boolean revokeSession(String userId, String sessionId) {
        int deleted = sessionMapper.delete(
                new LambdaQueryWrapper<UserSessionEntity>()
                        .eq(UserSessionEntity::getId, sessionId)
                        .eq(UserSessionEntity::getUserId, userId)
        );
        return deleted > 0;
    }

    public int revokeSessions(String userId, List<String> sessionIds, String keepSessionId) {
        if (sessionIds == null || sessionIds.isEmpty()) {
            return 0;
        }
        List<String> targetIds = sessionIds.stream()
                .filter(id -> id != null && !id.isBlank())
                .map(String::trim)
                .filter(id -> !id.equals(keepSessionId))
                .distinct()
                .toList();
        if (targetIds.isEmpty()) {
            return 0;
        }
        return sessionMapper.delete(
                new LambdaQueryWrapper<UserSessionEntity>()
                        .eq(UserSessionEntity::getUserId, userId)
                        .in(UserSessionEntity::getId, targetIds)
        );
    }

    public int revokeOtherSessions(String userId, String keepSessionId) {
        LambdaQueryWrapper<UserSessionEntity> wrapper = new LambdaQueryWrapper<UserSessionEntity>()
                .eq(UserSessionEntity::getUserId, userId);
        if (keepSessionId != null && !keepSessionId.isBlank()) {
            wrapper.ne(UserSessionEntity::getId, keepSessionId);
        }
        return sessionMapper.delete(wrapper);
    }

    @Scheduled(fixedDelay = 3600_000L)
    public void purgeExpiredSessions() {
        sessionMapper.delete(
                new LambdaQueryWrapper<UserSessionEntity>()
                        .lt(UserSessionEntity::getExpiresAt, System.currentTimeMillis())
        );
    }

    private String sha256Hex(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    public record CreatedSession(String sessionId, String rawToken, long expiresAt) {
    }

    public record AuthenticatedSession(String sessionId, String userId, String username) {
    }
}
