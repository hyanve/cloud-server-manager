package com.cloudserver.manager.ssh.gateway;

import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.vault.VaultService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.HandshakeInterceptor;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.util.List;
import java.util.Map;

@Component
public class SshHandshakeInterceptor implements HandshakeInterceptor {

    public static final String ATTR_TICKET_PAYLOAD = "sshTicket";

    private final SshWsTicketStore ticketStore;
    private final VaultService vaultService;
    private final CsmProperties properties;

    public SshHandshakeInterceptor(
            SshWsTicketStore ticketStore,
            VaultService vaultService,
            CsmProperties properties
    ) {
        this.ticketStore = ticketStore;
        this.vaultService = vaultService;
        this.properties = properties;
    }

    @Override
    public boolean beforeHandshake(
            ServerHttpRequest request,
            ServerHttpResponse response,
            WebSocketHandler wsHandler,
            Map<String, Object> attributes
    ) {
        if (!vaultService.isUnsealed()) {
            response.setStatusCode(HttpStatus.LOCKED);
            return false;
        }

        if (!isOriginAllowed(request)) {
            response.setStatusCode(HttpStatus.FORBIDDEN);
            return false;
        }

        String token = UriComponentsBuilder.fromUri(request.getURI())
                .build()
                .getQueryParams()
                .getFirst("ticket");
        SshWsTicketStore.WsTicketPayload payload = ticketStore.consume(token);
        if (payload == null) {
            response.setStatusCode(HttpStatus.UNAUTHORIZED);
            return false;
        }

        attributes.put(ATTR_TICKET_PAYLOAD, payload);
        return true;
    }

    @Override
    public void afterHandshake(
            ServerHttpRequest request,
            ServerHttpResponse response,
            WebSocketHandler wsHandler,
            Exception exception
    ) {
    }

    private boolean isOriginAllowed(ServerHttpRequest request) {
        String origin = request.getHeaders().getFirst(HttpHeaders.ORIGIN);
        if (origin == null || origin.isBlank()) {
            // Non-browser WebSocket clients without an Origin header rely on the one-time ticket.
            return true;
        }
        String normalizedOrigin = origin.trim();
        List<String> allowed = properties.getAuth().getAllowedOrigins();
        if (allowed != null && allowed.stream().anyMatch(normalizedOrigin::equalsIgnoreCase)) {
            return true;
        }

        // Also allow same-host access (e.g. Docker deployed behind arbitrary LAN IP / domain)
        try {
            URI originUri = URI.create(normalizedOrigin);
            String hostHeader = request.getHeaders().getFirst(HttpHeaders.HOST);
            if (request instanceof ServletServerHttpRequest servletReq) {
                String reqScheme = servletReq.getServletRequest().getScheme();
                int reqPort = servletReq.getServletRequest().getServerPort();
                String reqHost = servletReq.getServletRequest().getServerName();
                int originPort = originUri.getPort() != -1
                        ? originUri.getPort()
                        : ("https".equalsIgnoreCase(originUri.getScheme()) ? 443 : 80);
                if (reqHost != null && reqHost.equalsIgnoreCase(originUri.getHost())
                        && originUri.getScheme() != null
                        && originUri.getScheme().equalsIgnoreCase(reqScheme)
                        && originPort == reqPort) {
                    return true;
                }
            }
            if (hostHeader != null && originUri.getHost() != null) {
                String expectedAuthority = originUri.getPort() == -1
                        ? originUri.getHost()
                        : originUri.getHost() + ":" + originUri.getPort();
                return hostHeader.equalsIgnoreCase(expectedAuthority);
            }
        } catch (IllegalArgumentException ignored) {
        }
        return false;
    }
}
