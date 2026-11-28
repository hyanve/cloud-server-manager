package com.cloudserver.manager.auth;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Base64;
import java.util.Deque;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class PreAuthSessionStore {

    private final CsmProperties properties;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, PreAuthContext> sessions = new ConcurrentHashMap<>();
    private final Map<String, Deque<Long>> failedAttemptsByIp = new ConcurrentHashMap<>();
    private final Map<String, Deque<Long>> accountFailures = new ConcurrentHashMap<>();
    private final Map<String, Long> accountCooldowns = new ConcurrentHashMap<>();
    private final Deque<Long> globalFailures = new ArrayDeque<>();
    private volatile long globalCooldownUntil = 0L;

    public PreAuthSessionStore(CsmProperties properties) {
        this.properties = properties;
    }

    public void checkRateLimit(String clientIp) {
        checkRateLimit(clientIp, null);
    }

    public void checkRateLimit(String clientIp, String username) {
        long now = System.currentTimeMillis();
        if (globalCooldownUntil > now) {
            throw new BizException(ErrorCode.RATE_LIMITED, "Too many failed login attempts across system, please try again later");
        }

        String normUser = normalizeUsername(username);
        if (normUser != null) {
            Long cooldownUntil = accountCooldowns.get(normUser);
            if (cooldownUntil != null) {
                if (cooldownUntil > now) {
                    throw new BizException(ErrorCode.RATE_LIMITED, "Too many failed attempts for this account, please try again later");
                }
                accountCooldowns.remove(normUser, cooldownUntil);
            }
        }

        if (clientIp == null || clientIp.isBlank()) {
            return;
        }
        long ipWindowMs = Math.max(1, properties.getAuth().getIpWindowSeconds()) * 1000L;
        int ipMaxFailures = Math.max(1, properties.getAuth().getIpMaxFailures());
        long cutoff = now - ipWindowMs;
        Deque<Long> attempts = failedAttemptsByIp.get(clientIp);
        if (attempts == null) {
            return;
        }
        synchronized (attempts) {
            while (!attempts.isEmpty() && attempts.peekFirst() < cutoff) {
                attempts.pollFirst();
            }
            if (attempts.size() >= ipMaxFailures) {
                throw new BizException(ErrorCode.RATE_LIMITED);
            }
        }
    }

    public void recordFailure(String clientIp) {
        recordFailure(clientIp, null);
    }

    public void recordFailure(String clientIp, String username) {
        long now = System.currentTimeMillis();
        CsmProperties.Auth authCfg = properties.getAuth();

        if (clientIp != null && !clientIp.isBlank()) {
            long ipWindowMs = Math.max(1, authCfg.getIpWindowSeconds()) * 1000L;
            long cutoff = now - ipWindowMs;
            int maxTrackedIps = Math.max(1, authCfg.getMaxTrackedIps());

            Deque<Long> attempts = failedAttemptsByIp.get(clientIp);
            if (attempts == null) {
                if (failedAttemptsByIp.size() >= maxTrackedIps) {
                    pruneExpiredRateLimits(now);
                }
                if (failedAttemptsByIp.size() < maxTrackedIps) {
                    attempts = failedAttemptsByIp.computeIfAbsent(clientIp, k -> new ArrayDeque<>());
                }
            }
            if (attempts != null) {
                synchronized (attempts) {
                    while (!attempts.isEmpty() && attempts.peekFirst() < cutoff) {
                        attempts.pollFirst();
                    }
                    attempts.addLast(now);
                }
            }
        }

        String normUser = normalizeUsername(username);
        if (normUser != null) {
            long accountWindowMs = Math.max(1, authCfg.getAccountWindowSeconds()) * 1000L;
            int accountMaxFailures = Math.max(1, authCfg.getAccountMaxFailures());
            long accountCooldownMs = Math.max(1, authCfg.getAccountCooldownSeconds()) * 1000L;
            long cutoff = now - accountWindowMs;

            Deque<Long> attempts = accountFailures.computeIfAbsent(normUser, k -> new ArrayDeque<>());
            synchronized (attempts) {
                while (!attempts.isEmpty() && attempts.peekFirst() < cutoff) {
                    attempts.pollFirst();
                }
                attempts.addLast(now);
                if (attempts.size() >= accountMaxFailures) {
                    accountCooldowns.put(normUser, now + accountCooldownMs);
                    attempts.clear();
                }
            }
        }

        long globalWindowMs = Math.max(1, authCfg.getGlobalWindowSeconds()) * 1000L;
        int globalMaxFailures = Math.max(1, authCfg.getGlobalMaxFailures());
        long globalCooldownMs = Math.max(1, authCfg.getGlobalCooldownSeconds()) * 1000L;
        long globalCutoff = now - globalWindowMs;
        synchronized (globalFailures) {
            while (!globalFailures.isEmpty() && globalFailures.peekFirst() < globalCutoff) {
                globalFailures.pollFirst();
            }
            globalFailures.addLast(now);
            if (globalFailures.size() >= globalMaxFailures) {
                globalCooldownUntil = now + globalCooldownMs;
                globalFailures.clear();
            }
        }
    }

    public void clearFailures(String clientIp) {
        clearFailures(clientIp, null);
    }

    public void clearFailures(String clientIp, String username) {
        if (clientIp != null) {
            failedAttemptsByIp.remove(clientIp);
        }
        String normUser = normalizeUsername(username);
        if (normUser != null) {
            accountFailures.remove(normUser);
            accountCooldowns.remove(normUser);
        }
        synchronized (globalFailures) {
            globalFailures.clear();
            globalCooldownUntil = 0L;
        }
    }

    public String create(String userId, byte[] candidateDek) {
        byte[] rawToken = new byte[32];
        secureRandom.nextBytes(rawToken);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(rawToken);
        String tokenHash = sha256Hex(token);
        long expiresAt = System.currentTimeMillis() + (properties.getAuth().getPreAuthTtlSeconds() * 1000L);
        sessions.put(tokenHash, new PreAuthContext(tokenHash, userId, candidateDek.clone(), expiresAt));
        return token;
    }

    public PreAuthContext getRequired(String token) {
        if (token == null || token.isBlank()) {
            throw new BizException(ErrorCode.PRE_AUTH_EXPIRED);
        }
        String tokenHash = sha256Hex(token);
        PreAuthContext ctx = sessions.get(tokenHash);
        if (ctx == null || ctx.expiresAt() < System.currentTimeMillis()) {
            remove(token);
            throw new BizException(ErrorCode.PRE_AUTH_EXPIRED);
        }
        return ctx;
    }

    public boolean recordPreAuthFailure(String token) {
        if (token == null || token.isBlank()) {
            return true;
        }
        String tokenHash = sha256Hex(token);
        PreAuthContext ctx = sessions.get(tokenHash);
        if (ctx == null || ctx.expiresAt() < System.currentTimeMillis()) {
            remove(token);
            return true;
        }
        int maxFailures = Math.max(1, properties.getAuth().getMaxPreAuthFailures());
        if (ctx.incrementFailures() >= maxFailures) {
            remove(token);
            return true;
        }
        return false;
    }

    public void remove(String token) {
        if (token == null || token.isBlank()) {
            return;
        }
        PreAuthContext removed = sessions.remove(sha256Hex(token));
        if (removed != null) {
            removed.wipe();
        }
    }

    @Scheduled(fixedDelay = 30000)
    public void cleanupExpired() {
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, PreAuthContext>> it = sessions.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, PreAuthContext> entry = it.next();
            if (entry.getValue().expiresAt() < now) {
                it.remove();
                entry.getValue().wipe();
            }
        }
        pruneExpiredRateLimits(now);
    }

    private void pruneExpiredRateLimits(long now) {
        CsmProperties.Auth authCfg = properties.getAuth();
        long ipCutoff = now - (Math.max(1, authCfg.getIpWindowSeconds()) * 1000L);
        Iterator<Map.Entry<String, Deque<Long>>> ipIt = failedAttemptsByIp.entrySet().iterator();
        while (ipIt.hasNext()) {
            Deque<Long> deque = ipIt.next().getValue();
            synchronized (deque) {
                while (!deque.isEmpty() && deque.peekFirst() < ipCutoff) {
                    deque.pollFirst();
                }
                if (deque.isEmpty()) {
                    ipIt.remove();
                }
            }
        }

        long accountCutoff = now - (Math.max(1, authCfg.getAccountWindowSeconds()) * 1000L);
        Iterator<Map.Entry<String, Deque<Long>>> accIt = accountFailures.entrySet().iterator();
        while (accIt.hasNext()) {
            Deque<Long> deque = accIt.next().getValue();
            synchronized (deque) {
                while (!deque.isEmpty() && deque.peekFirst() < accountCutoff) {
                    deque.pollFirst();
                }
                if (deque.isEmpty()) {
                    accIt.remove();
                }
            }
        }

        accountCooldowns.entrySet().removeIf(entry -> entry.getValue() <= now);

        long globalCutoff = now - (Math.max(1, authCfg.getGlobalWindowSeconds()) * 1000L);
        synchronized (globalFailures) {
            while (!globalFailures.isEmpty() && globalFailures.peekFirst() < globalCutoff) {
                globalFailures.pollFirst();
            }
        }
    }

    private String normalizeUsername(String username) {
        if (username == null) {
            return null;
        }
        String trimmed = username.trim().toLowerCase(Locale.ROOT);
        return trimmed.isEmpty() ? null : trimmed;
    }

    private String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    public static final class PreAuthContext {
        private final String tokenHash;
        private final String userId;
        private final byte[] candidateDek;
        private final long expiresAt;
        private final AtomicInteger failedAttempts = new AtomicInteger(0);

        public PreAuthContext(String tokenHash, String userId, byte[] candidateDek, long expiresAt) {
            this.tokenHash = tokenHash;
            this.userId = userId;
            this.candidateDek = candidateDek;
            this.expiresAt = expiresAt;
        }

        public String tokenHash() {
            return tokenHash;
        }

        public String userId() {
            return userId;
        }

        public byte[] candidateDek() {
            return candidateDek;
        }

        public long expiresAt() {
            return expiresAt;
        }

        public int incrementFailures() {
            return failedAttempts.incrementAndGet();
        }

        public void wipe() {
            Arrays.fill(candidateDek, (byte) 0);
        }
    }
}
