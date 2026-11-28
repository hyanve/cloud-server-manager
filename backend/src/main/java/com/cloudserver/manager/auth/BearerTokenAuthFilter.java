package com.cloudserver.manager.auth;

import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.vault.VaultService;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

@Component
public class BearerTokenAuthFilter extends OncePerRequestFilter {

    private final SessionService sessionService;
    private final VaultService vaultService;
    private final ObjectMapper objectMapper;

    public BearerTokenAuthFilter(
            SessionService sessionService,
            VaultService vaultService,
            ObjectMapper objectMapper
    ) {
        this.sessionService = sessionService;
        this.vaultService = vaultService;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String path = request.getRequestURI();
        if (!path.startsWith("/api/")) {
            filterChain.doFilter(request, response);
            return;
        }

        String rawToken = extractBearerToken(request);
        if (rawToken != null) {
            SessionService.AuthenticatedSession session = sessionService.validateToken(rawToken);
            if (session != null) {
                AuthenticatedUser principal = new AuthenticatedUser(
                        session.userId(),
                        session.username(),
                        session.sessionId()
                );
                UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                        principal,
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))
                );
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
        }

        boolean publicEndpoint = isPublicEndpoint(path);
        if (!publicEndpoint) {
            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                writeError(response, ErrorCode.UNAUTHORIZED, ErrorCode.UNAUTHORIZED.getDefaultMessage());
                return;
            }
            if (!isVaultSealAllowedEndpoint(path) && !vaultService.isUnsealed()) {
                writeError(response, ErrorCode.VAULT_SEALED, ErrorCode.VAULT_SEALED.getDefaultMessage());
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private boolean isPublicEndpoint(String path) {
        return path.equals("/api/v1/system/status")
                || path.startsWith("/api/v1/setup/")
                || path.startsWith("/api/v1/auth/login/");
    }

    private boolean isVaultSealAllowedEndpoint(String path) {
        return path.equals("/api/v1/auth/logout")
                || path.equals("/api/v1/auth/vault/lock");
    }

    private String extractBearerToken(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            String token = header.substring(7).trim();
            return token.isEmpty() ? null : token;
        }
        return null;
    }

    private void writeError(HttpServletResponse response, ErrorCode errorCode, String message) throws IOException {
        response.setStatus(errorCode.getHttpStatus().value());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(objectMapper.writeValueAsString(ApiResponse.error(errorCode.getCode(), message)));
    }
}
