package com.cloudserver.manager.provider.gcp;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.proxy.ProxyHttpClientFactory;
import com.cloudserver.manager.proxy.ProxyService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.netty.http.client.HttpClient;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Signs Google Service Account JWT assertions (RS256) and caches OAuth2 bearer tokens.
 */
@Component
public class GcpAuthClient {

    private static final Logger log = LoggerFactory.getLogger(GcpAuthClient.class);
    private static final String COMPUTE_SCOPE = "https://www.googleapis.com/auth/compute";
    private static final String JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    private static final long REFRESH_BUFFER_SECONDS = 60L;

    private final ProxyService proxyService;
    private final ProxyHttpClientFactory clientFactory;
    private final CsmProperties properties;
    private final ObjectMapper objectMapper;
    private final Map<String, CachedToken> tokenCache = new ConcurrentHashMap<>();

    public GcpAuthClient(
            ProxyService proxyService,
            ProxyHttpClientFactory clientFactory,
            CsmProperties properties,
            ObjectMapper objectMapper
    ) {
        this.proxyService = proxyService;
        this.clientFactory = clientFactory;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    public String getAccessToken(ProviderContext ctx) {
        String clientEmail = ctx.credential("clientEmail");
        String privateKeyPem = ctx.credential("privateKey");
        String privateKeyId = ctx.credential("privateKeyId");
        String effectiveTokenUri = resolveTokenUri(ctx);

        if (clientEmail == null || clientEmail.isBlank() || privateKeyPem == null || privateKeyPem.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Service Account credentials are incomplete");
        }

        boolean skipCache = "draft".equals(ctx.accountId());
        String cacheKey = buildCacheKey(clientEmail, privateKeyId, effectiveTokenUri, ctx.proxyId());
        long nowEpoch = Instant.now().getEpochSecond();

        if (!skipCache) {
            CachedToken cached = tokenCache.get(cacheKey);
            if (cached != null && cached.expiresAtEpochSeconds() - REFRESH_BUFFER_SECONDS > nowEpoch) {
                return cached.accessToken();
            }
        }

        String assertion = buildSignedJwt(clientEmail, privateKeyPem, privateKeyId, effectiveTokenUri, nowEpoch);
        String body = "grant_type=" + urlEncode(JWT_BEARER_GRANT_TYPE)
                + "&assertion=" + urlEncode(assertion);

        long startMs = System.currentTimeMillis();
        HttpClient client = proxyService.getHttpClient(ctx.proxyId());
        ProxyHttpClientFactory.ProxyHttpResponse resp;
        try {
            resp = clientFactory.execute(
                    client,
                    "POST",
                    effectiveTokenUri,
                    Map.of(
                            "Content-Type", "application/x-www-form-urlencoded",
                            "Accept", "application/json"
                    ),
                    body.getBytes(StandardCharsets.UTF_8)
            );
        } catch (Exception e) {
            log.error("GCP OAuth token request failed: clientEmail={}, tokenUri={}, proxyId={}, error={}",
                    clientEmail, effectiveTokenUri, ctx.proxyId(), e.getMessage(), e);
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP OAuth token request failed: " + e.getMessage());
        }

        String respStr = resp.bodyString();
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            String err = extractTokenError(resp.statusCode(), respStr);
            log.warn("GCP OAuth token exchange rejected: clientEmail={}, tokenUri={}, proxyId={}, error={}",
                    clientEmail, effectiveTokenUri, ctx.proxyId(), err);
            throw new BizException(ErrorCode.BAD_REQUEST, err);
        }

        JsonNode json;
        try {
            json = objectMapper.readTree(respStr);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid JSON from GCP OAuth token endpoint");
        }

        String accessToken = json.path("access_token").asText("");
        if (accessToken.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP OAuth token response missing access_token");
        }
        long expiresIn = json.path("expires_in").asLong(3600L);
        long expiresAt = nowEpoch + Math.max(60L, expiresIn);
        log.info("Acquired GCP OAuth token: clientEmail={}, proxyId={}, expiresIn={}s, elapsedMs={}",
                clientEmail, ctx.proxyId(), expiresIn, System.currentTimeMillis() - startMs);

        if (!skipCache) {
            tokenCache.put(cacheKey, new CachedToken(accessToken, expiresAt));
        }
        return accessToken;
    }

    public void invalidate(ProviderContext ctx) {
        String clientEmail = ctx.credential("clientEmail");
        if (clientEmail == null || clientEmail.isBlank()) {
            return;
        }
        String cacheKey = buildCacheKey(
                clientEmail,
                ctx.credential("privateKeyId"),
                resolveTokenUri(ctx),
                ctx.proxyId()
        );
        tokenCache.remove(cacheKey);
        log.info("Invalidated cached GCP OAuth token for clientEmail={}, proxyId={}", clientEmail, ctx.proxyId());
    }

    private String resolveTokenUri(ProviderContext ctx) {
        String override = properties.getProviders().getGcpTokenUriOverride();
        if (override != null && !override.isBlank()) {
            return override.trim();
        }
        String fromCred = ctx.credential("tokenUri");
        if (fromCred != null && !fromCred.isBlank()) {
            return fromCred.trim();
        }
        return GcpServiceAccountParser.DEFAULT_TOKEN_URI;
    }

    private String buildSignedJwt(
            String clientEmail,
            String privateKeyPem,
            String privateKeyId,
            String tokenUri,
            long nowEpoch
    ) {
        try {
            ObjectNode header = objectMapper.createObjectNode();
            header.put("alg", "RS256");
            header.put("typ", "JWT");
            if (privateKeyId != null && !privateKeyId.isBlank()) {
                header.put("kid", privateKeyId);
            }

            ObjectNode claims = objectMapper.createObjectNode();
            claims.put("iss", clientEmail);
            claims.put("scope", COMPUTE_SCOPE);
            claims.put("aud", tokenUri);
            claims.put("iat", nowEpoch);
            claims.put("exp", nowEpoch + 3600L);

            Base64.Encoder b64Url = Base64.getUrlEncoder().withoutPadding();
            String signingInput = b64Url.encodeToString(objectMapper.writeValueAsBytes(header))
                    + "."
                    + b64Url.encodeToString(objectMapper.writeValueAsBytes(claims));

            RSAPrivateKey privateKey = GcpServiceAccountParser.parsePrivateKey(privateKeyPem);
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update(signingInput.getBytes(StandardCharsets.UTF_8));
            byte[] sigBytes = signature.sign();

            return signingInput + "." + b64Url.encodeToString(sigBytes);
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to sign GCP Service Account JWT: " + e.getMessage());
        }
    }

    private String extractTokenError(int status, String body) {
        if (body != null && !body.isBlank()) {
            try {
                JsonNode node = objectMapper.readTree(body);
                String err = node.path("error").asText("");
                String desc = node.path("error_description").asText("");
                if (!err.isBlank() && !desc.isBlank()) {
                    return "GCP OAuth (" + status + "): " + err + " - " + desc;
                }
                if (!desc.isBlank()) {
                    return "GCP OAuth (" + status + "): " + desc;
                }
                if (!err.isBlank()) {
                    return "GCP OAuth (" + status + "): " + err;
                }
            } catch (Exception ignored) {
            }
        }
        return "GCP OAuth token endpoint returned HTTP " + status;
    }

    private static String buildCacheKey(String clientEmail, String keyId, String tokenUri, String proxyId) {
        return clientEmail + "|" + (keyId != null ? keyId : "") + "|" + tokenUri + "|" + (proxyId != null ? proxyId : "direct");
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private record CachedToken(String accessToken, long expiresAtEpochSeconds) {
    }
}
