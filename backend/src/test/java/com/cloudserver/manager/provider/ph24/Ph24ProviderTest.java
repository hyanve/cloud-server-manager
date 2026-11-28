package com.cloudserver.manager.provider.ph24;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.provider.AddRuleCommand;
import com.cloudserver.manager.provider.CloudProviderSpi;
import com.cloudserver.manager.provider.PowerAction;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderType;
import com.cloudserver.manager.provider.RuleOperationResult;
import com.cloudserver.manager.proxy.ProxyHttpClientFactory;
import com.cloudserver.manager.proxy.ProxyService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class Ph24ProviderTest {

    private HttpServer mockServer;
    private Ph24Provider provider;
    private ProxyHttpClientFactory clientFactory;
    private final ObjectMapper objectMapper = new ObjectMapper();

    private final AtomicBoolean cloudEnabled = new AtomicBoolean(true);
    private final AtomicReference<String> lastPowerAction = new AtomicReference<>();
    private final AtomicReference<String> lastIdempotencyKey = new AtomicReference<>();
    private String vpsFirewallStateJson;

    @BeforeEach
    void setUp() throws Exception {
        vpsFirewallStateJson = """
                {
                  "id": "fw_vps_1",
                  "name": "edge-fw",
                  "description": "VPS edge firewall",
                  "inbound": {
                    "policy": "drop",
                    "rules": [
                      {"action":"allow","protocol":"tcp","port":"443","addresses":["any"],"description":"HTTPS"}
                    ]
                  },
                  "outbound": {"policy": "allow", "rules": []},
                  "servers": [{"id":"vps_1","hostname":"fra-node-1"}]
                }
                """;

        mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockServer.createContext("/api/v1/projects/prj_test", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getRawQuery();
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            if (!"Bearer ph24_secret_token".equals(auth)) {
                sendJson(exchange, 401, "{\"title\":\"Unauthorized\"}");
                return;
            }

            if (path.equals("/api/v1/projects/prj_test")) {
                sendJson(exchange, 200, "{\"id\":\"prj_test\",\"name\":\"Frankfurt Infra\"}");
            } else if (path.equals("/api/v1/projects/prj_test/vps")) {
                if (query != null && query.contains("cursor=page2")) {
                    sendJson(exchange, 200, """
                            {
                              "data":[{"id":"vps_2","hostname":"fra-node-2","label":null,"state":"stopped","cores":2,"memory_mib":2048,"disk_gib":40,"os":"Debian 12","ipv4":"198.51.100.2","ipv6":null,"location_id":"loc_fra"}],
                              "meta":{"limit":100,"has_more":false,"next_cursor":null}
                            }
                            """);
                } else {
                    sendJson(exchange, 200, """
                            {
                              "data":[{"id":"vps_1","hostname":"fra-node-1","label":"Gateway","state":"running","cores":4,"memory_mib":8192,"disk_gib":80,"os":"Ubuntu 24.04","ipv4":"198.51.100.1","ipv6":"2001:db8::1","location_id":"loc_fra"}],
                              "meta":{"limit":100,"has_more":true,"next_cursor":"page2"}
                            }
                            """);
                }
            } else if (path.equals("/api/v1/projects/prj_test/vps/vps_1/power")) {
                JsonNode body = objectMapper.readTree(exchange.getRequestBody().readAllBytes());
                lastPowerAction.set(body.path("action").asText());
                sendJson(exchange, 202, "{\"id\":\"vps_1\",\"subscription_id\":\"sub_1\",\"hostname\":\"fra-node-1\"}");
            } else if (path.equals("/api/v1/projects/prj_test/firewalls")) {
                sendJson(exchange, 200, """
                        {"data":[{"id":"fw_vps_1"}],"max":10,"meta":{"limit":100,"has_more":false}}
                        """);
            } else if (path.equals("/api/v1/projects/prj_test/firewalls/fw_vps_1")) {
                if ("PUT".equalsIgnoreCase(exchange.getRequestMethod())) {
                    vpsFirewallStateJson = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                    sendJson(exchange, 200, "{\"saved\":true,\"lockout\":[{\"message\":\"SSH port 22 check\"}],\"firewall\":" + vpsFirewallStateJson + "}");
                } else {
                    sendJson(exchange, 200, vpsFirewallStateJson);
                }
            } else if (path.startsWith("/api/v1/projects/prj_test/cloud/")) {
                if (!cloudEnabled.get()) {
                    sendJson(exchange, 404, "{\"title\":\"Not Found\"}");
                    return;
                }
                if (path.equals("/api/v1/projects/prj_test/cloud/servers")) {
                    sendJson(exchange, 200, """
                            {
                              "data":[{"id":"srv_1","name":"k8s-worker","state":"running","boot_volume_gb":50,"image_name":"Debian 12","location_id":"clo_fra","addresses":[{"network":"external","address":"203.0.113.10","version":4,"type":"floating"},{"network":"private","address":"10.10.0.5","version":4,"type":"fixed"}]}],
                              "meta":{"limit":100,"has_more":false}
                            }
                            """);
                } else if (path.equals("/api/v1/projects/prj_test/cloud/firewalls")) {
                    sendJson(exchange, 200, """
                            {"data":[{"id":"fwl_1"}],"meta":{"limit":100,"has_more":false}}
                            """);
                } else if (path.equals("/api/v1/projects/prj_test/cloud/firewalls/fwl_1")) {
                    sendJson(exchange, 200, """
                            {
                              "id":"fwl_1","name":"cloud-fw","description":"Nova SG",
                              "rules":[{"id":"fwr_1","openstack_id":"os_1","direction":"inbound","ip_version":"ipv4","protocol":"tcp","port_min":22,"port_max":22,"remote_cidr":"1.2.3.4/32","description":"SSH"}],
                              "servers":[{"id":"srv_1","name":"k8s-worker"}]
                            }
                            """);
                } else if (path.equals("/api/v1/projects/prj_test/cloud/firewalls/fwl_1/rules")) {
                    lastIdempotencyKey.set(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
                    sendJson(exchange, 202, "{\"id\":\"fwl_1\",\"name\":\"cloud-fw\",\"description\":\"Nova SG\",\"rules\":[],\"servers\":[]}");
                } else if (path.equals("/api/v1/projects/prj_test/cloud/firewalls/fwl_1/rules/fwr_1")) {
                    lastIdempotencyKey.set(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
                    sendJson(exchange, 202, "{\"id\":\"fwl_1\",\"name\":\"cloud-fw\",\"description\":\"Nova SG\",\"rules\":[],\"servers\":[]}");
                } else {
                    sendJson(exchange, 404, "{}");
                }
            } else {
                sendJson(exchange, 404, "{}");
            }
        });
        mockServer.createContext("/api/v1/projects/prj_nopv", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/api/v1/projects/prj_nopv/vps")) {
                sendJson(exchange, 200, "{\"data\":[],\"meta\":{\"limit\":1,\"has_more\":false}}");
            } else {
                sendJson(exchange, 404, "{\"type\":\"https://ph24.io/problems/not-found\",\"title\":\"Not found.\",\"status\":404}");
            }
        });
        mockServer.createContext("/api/v1/projects/prj_missing", exchange ->
                sendJson(exchange, 404, "{\"type\":\"https://ph24.io/problems/not-found\",\"title\":\"Not found.\",\"status\":404}"));
        mockServer.start();

        CsmProperties props = new CsmProperties();
        props.getProviders().setPh24BaseUrl("http://127.0.0.1:" + mockServer.getAddress().getPort() + "/api/v1");
        clientFactory = new ProxyHttpClientFactory(props);
        ProxyService stubProxyService = new ProxyService(null, null, null, clientFactory, null, null, props, objectMapper) {
            @Override
            public reactor.netty.http.client.HttpClient getHttpClient(String proxyId) {
                return clientFactory.getDirectClient();
            }
        };
        provider = new Ph24Provider(stubProxyService, clientFactory, props, objectMapper);
    }

    @AfterEach
    void tearDown() {
        if (mockServer != null) mockServer.stop(0);
        if (clientFactory != null) clientFactory.shutdown();
    }

    @Test
    void shouldSyncDualFamiliesWithCursorPaginationAndMutateRules() {
        ProviderContext ctx = new ProviderContext(
                "acc_1",
                ProviderType.PH24,
                null,
                Map.of("apiToken", "ph24_secret_token"),
                Map.of("projectId", "prj_test")
        );

        assertTrue(provider.validateCredentials(ctx).contains("Frankfurt Infra"));

        CloudProviderSpi.SyncResult sync = provider.syncAll(ctx);
        assertEquals(3, sync.servers().size()); // 2 VPS across 2 cursor pages + 1 Cloud Server
        assertEquals(2, sync.securityGroups().size());
        assertEquals(List.of("fw_vps_1"), sync.servers().get(0).securityGroupIds());

        // Power action mapping: STOP -> shutdown, FORCE_STOP -> stop
        provider.executePowerAction(ctx, "ph24_vps", "vps_1", "fra", PowerAction.STOP);
        assertEquals("shutdown", lastPowerAction.get());
        provider.executePowerAction(ctx, "ph24_vps", "vps_1", "fra", PowerAction.FORCE_STOP);
        assertEquals("stop", lastPowerAction.get());

        // Verify add + update + delete rule lifecycle on ph24_vps_fw
        RuleOperationResult addRes = provider.addRules(
                ctx,
                "ph24_vps_fw",
                "fw_vps_1",
                "fra",
                List.of(new AddRuleCommand("inbound", "allow", "tcp", "22", "1.2.3.4/32", 1, "My SSH"))
        );
        assertEquals(2, addRes.refreshedGroup().rules().size());
        assertEquals(List.of("SSH port 22 check"), addRes.warnings());

        // Edit rule in-place via vps:inbound:1
        RuleOperationResult updRes = provider.updateRule(
                ctx,
                "ph24_vps_fw",
                "fw_vps_1",
                "fra",
                "vps:inbound:1",
                new AddRuleCommand("inbound", "allow", "tcp", "2222", "5.6.7.8/32", 1, "Updated SSH")
        );
        assertEquals(2, updRes.refreshedGroup().rules().size());
        assertEquals("2222", updRes.refreshedGroup().rules().get(1).portRange());
        assertEquals("5.6.7.8/32", updRes.refreshedGroup().rules().get(1).cidr());
        assertEquals(List.of("SSH port 22 check"), updRes.warnings());

        // Delete rule by vps:inbound:0
        RuleOperationResult delRes = provider.deleteRule(ctx, "ph24_vps_fw", "fw_vps_1", "fra", "inbound", "vps:inbound:0");
        assertEquals(1, delRes.refreshedGroup().rules().size());
        assertEquals("2222", delRes.refreshedGroup().rules().get(0).portRange());

        // Cloud firewall adds/updates/deletes send Idempotency-Key
        provider.addRules(
                ctx,
                "ph24_cloud_fw",
                "fwl_1",
                "fra",
                List.of(new AddRuleCommand("inbound", "allow", "tcp", "80", "0.0.0.0/0", 1, "HTTP"))
        );
        assertNotNull(lastIdempotencyKey.get());

        lastIdempotencyKey.set(null);
        provider.updateRule(
                ctx,
                "ph24_cloud_fw",
                "fwl_1",
                "fra",
                "fwr_1",
                new AddRuleCommand("inbound", "allow", "tcp", "8443", "1.2.3.4/32", 1, "HTTPS Alt")
        );
        assertNotNull(lastIdempotencyKey.get());

        // Graceful skip when cloud endpoints return 404
        cloudEnabled.set(false);
        CloudProviderSpi.SyncResult vpsOnly = provider.syncAll(ctx);
        assertEquals(2, vpsOnly.servers().size());
        assertEquals(1, vpsOnly.securityGroups().size());
    }

    @Test
    void shouldFallbackToVpsProbeWhenProjectEndpointReturns404Or403() {
        ProviderContext fallbackCtx = new ProviderContext(
                "acc_nopv",
                ProviderType.PH24,
                null,
                Map.of("apiToken", "ph24_secret_token"),
                Map.of("projectId", "https://ph24.io/projects/prj_nopv/vps")
        );
        String msg = provider.validateCredentials(fallbackCtx);
        assertTrue(msg.contains("prj_nopv"));
        assertTrue(msg.contains("VPS API"));

        ProviderContext missingCtx = new ProviderContext(
                "acc_missing",
                ProviderType.PH24,
                null,
                Map.of("apiToken", "ph24_secret_token"),
                Map.of("projectId", "prj_missing")
        );
        BizException ex = assertThrows(BizException.class, () -> provider.validateCredentials(missingCtx));
        assertTrue(ex.getMessage().contains("prj_"));
    }

    private void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
