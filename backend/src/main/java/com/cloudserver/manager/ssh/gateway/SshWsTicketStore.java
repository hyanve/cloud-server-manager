package com.cloudserver.manager.ssh.gateway;

import com.cloudserver.manager.config.CsmProperties;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class SshWsTicketStore {

    private final SecureRandom secureRandom = new SecureRandom();
    private final ConcurrentHashMap<String, WsTicketPayload> tickets = new ConcurrentHashMap<>();
    private final CsmProperties properties;

    public SshWsTicketStore(CsmProperties properties) {
        this.properties = properties;
    }

    public IssuedTicket issue(
            String userId,
            String clientIp,
            String serverId,
            String host,
            int port,
            String username,
            String credentialId,
            String proxyId,
            int cols,
            int rows
    ) {
        long now = System.currentTimeMillis();
        purgeExpired(now);

        long ttlMs = Math.max(5L, properties.getSsh().getWsTicketTtlSeconds()) * 1000L;
        long expiresAt = now + ttlMs;

        byte[] raw = new byte[32];
        secureRandom.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);

        WsTicketPayload payload = new WsTicketPayload(
                userId,
                clientIp,
                serverId,
                host,
                port,
                username,
                credentialId,
                proxyId,
                cols,
                rows,
                expiresAt
        );
        tickets.put(token, payload);
        return new IssuedTicket(token, expiresAt);
    }

    public WsTicketPayload consume(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        long now = System.currentTimeMillis();
        purgeExpired(now);
        WsTicketPayload payload = tickets.remove(token);
        if (payload == null || payload.expiresAt() < now) {
            return null;
        }
        return payload;
    }

    private void purgeExpired(long now) {
        tickets.entrySet().removeIf(entry -> entry.getValue().expiresAt() < now);
    }

    public record IssuedTicket(String ticket, long expiresAt) {
    }

    public record WsTicketPayload(
            String userId,
            String clientIp,
            String serverId,
            String host,
            int port,
            String username,
            String credentialId,
            String proxyId,
            int cols,
            int rows,
            long expiresAt
    ) {
    }
}
