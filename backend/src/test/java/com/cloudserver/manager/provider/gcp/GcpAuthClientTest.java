package com.cloudserver.manager.provider.gcp;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderType;
import com.cloudserver.manager.proxy.ProxyHttpClientFactory;
import com.cloudserver.manager.proxy.ProxyService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.netty.http.client.HttpClient;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class GcpAuthClientTest {

    private HttpServer mockTokenServer;
    private ProxyHttpClientFactory clientFactory;
    private GcpAuthClient authClient;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final AtomicInteger tokenRequests = new AtomicInteger(0);
    private RSAPublicKey publicKey;
    private String privateKeyPem;
    private String tokenEndpoint;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        publicKey = (RSAPublicKey) kp.getPublic();
        String b64Priv = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                .encodeToString(kp.getPrivate().getEncoded());
        privateKeyPem = "-----BEGIN PRIVATE KEY-----\n" + b64Priv + "\n-----END PRIVATE KEY-----\n";

        mockTokenServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockTokenServer.createContext("/token", exchange -> {
            int count = tokenRequests.incrementAndGet();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String assertion = null;
            for (String pair : body.split("&")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2 && "assertion".equals(kv[0])) {
                    assertion = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                }
            }
            assertNotNull(assertion, "assertion JWT must be present");

            String[] parts = assertion.split("\\.");
            assertEquals(3, parts.length);
            try {
                byte[] sig = Base64.getUrlDecoder().decode(parts[2]);
                Signature verifier = Signature.getInstance("SHA256withRSA");
                verifier.initVerify(publicKey);
                verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
                assertTrue(verifier.verify(sig), "JWT RS256 signature must verify against public key");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }

            JsonNode claims = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            assertEquals("csm-bot@demo-proj.iam.gserviceaccount.com", claims.path("iss").asText());
            assertEquals("https://www.googleapis.com/auth/compute", claims.path("scope").asText());

            byte[] resp = ("{\"access_token\":\"ya29.mock_" + count + "\",\"expires_in\":3600,\"token_type\":\"Bearer\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(resp);
            }
        });
        mockTokenServer.start();
        tokenEndpoint = "http://127.0.0.1:" + mockTokenServer.getAddress().getPort() + "/token";

        CsmProperties props = new CsmProperties();
        clientFactory = new ProxyHttpClientFactory(props);
        ProxyService stubProxyService = new ProxyService(null, null, null, clientFactory, null, null, props, objectMapper) {
            @Override
            public HttpClient getHttpClient(String proxyId) {
                return clientFactory.getDirectClient();
            }
        };
        authClient = new GcpAuthClient(stubProxyService, clientFactory, props, objectMapper);
    }

    @AfterEach
    void tearDown() {
        if (mockTokenServer != null) mockTokenServer.stop(0);
        if (clientFactory != null) clientFactory.shutdown();
    }

    @Test
    void shouldParseServiceAccountAndCacheAndInvalidateTokens() throws Exception {
        String rawJson = objectMapper.writeValueAsString(Map.of(
                "type", "service_account",
                "project_id", "demo-proj",
                "private_key_id", "key_1",
                "private_key", privateKeyPem,
                "client_email", "csm-bot@demo-proj.iam.gserviceaccount.com",
                "token_uri", tokenEndpoint
        ));

        var parsed = GcpServiceAccountParser.parse(objectMapper, rawJson);
        assertEquals("demo-proj", parsed.projectId());
        assertEquals("csm-bot@demo-proj.iam.gserviceaccount.com", parsed.clientEmail());

        ProviderContext ctx = new ProviderContext(
                "acc_gcp_1",
                ProviderType.GCP,
                null,
                Map.of(
                        "clientEmail", parsed.clientEmail(),
                        "privateKey", parsed.privateKey(),
                        "privateKeyId", parsed.privateKeyId(),
                        "tokenUri", parsed.tokenUri(),
                        "jsonProjectId", parsed.projectId()
                ),
                Map.of("projectId", "demo-proj")
        );

        String t1 = authClient.getAccessToken(ctx);
        String t2 = authClient.getAccessToken(ctx);
        assertEquals("ya29.mock_1", t1);
        assertEquals(t1, t2);
        assertEquals(1, tokenRequests.get());

        authClient.invalidate(ctx);
        String t3 = authClient.getAccessToken(ctx);
        assertEquals("ya29.mock_2", t3);
        assertEquals(2, tokenRequests.get());

        // Draft context bypasses cache
        ProviderContext draftCtx = new ProviderContext(
                "draft",
                ProviderType.GCP,
                null,
                ctx.credentials(),
                ctx.scope()
        );
        assertEquals("ya29.mock_3", authClient.getAccessToken(draftCtx));
        assertEquals(3, tokenRequests.get());
    }

    @Test
    void shouldRejectInvalidServiceAccountJson() {
        assertThrows(BizException.class, () -> GcpServiceAccountParser.parse(objectMapper, "{}"));
        assertThrows(BizException.class, () -> GcpServiceAccountParser.parse(objectMapper,
                "{\"type\":\"authorized_user\",\"client_email\":\"a@b.com\",\"private_key\":\"bad\"}"));
        assertThrows(BizException.class, () -> GcpServiceAccountParser.parse(objectMapper,
                "{\"type\":\"service_account\",\"client_email\":\"a@b.com\",\"private_key\":\"not-a-key\"}"));
    }
}
