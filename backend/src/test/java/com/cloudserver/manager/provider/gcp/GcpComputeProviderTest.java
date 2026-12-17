package com.cloudserver.manager.provider.gcp;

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
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.netty.http.client.HttpClient;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class GcpComputeProviderTest {

    private HttpServer mockServer;
    private ProxyHttpClientFactory clientFactory;
    private GcpComputeProvider provider;
    private final ObjectMapper objectMapper = new ObjectMapper();

    private String privateKeyPem;
    private final AtomicBoolean projectGetForbidden = new AtomicBoolean(false);
    private final AtomicBoolean aggregatedPoliciesForbidden = new AtomicBoolean(false);
    private final AtomicBoolean vpcFirewallsEnabled = new AtomicBoolean(false);
    private final AtomicBoolean forceOne401 = new AtomicBoolean(false);
    private final AtomicReference<String> lastPowerEndpoint = new AtomicReference<>();
    private final AtomicInteger operationPollCount = new AtomicInteger(0);
    private final AtomicInteger vpcDeleteCount = new AtomicInteger(0);
    private final AtomicInteger vpcCreateCount = new AtomicInteger(0);
    private ObjectNode globalPolicyState;
    private ObjectNode regionalPolicyState;
    private ArrayNode vpcFirewallsState;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        String b64Priv = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                .encodeToString(kp.getPrivate().getEncoded());
        privateKeyPem = "-----BEGIN PRIVATE KEY-----\n" + b64Priv + "\n-----END PRIVATE KEY-----\n";

        globalPolicyState = (ObjectNode) objectMapper.readTree("""
                {
                  "id": "9001",
                  "name": "edge-ngfw-global",
                  "description": "Global NGFW Policy",
                  "associations": [
                    {"name": "assoc-default", "attachmentTarget": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/networks/default"}
                  ],
                  "rules": [
                    {
                      "priority": 1000,
                      "direction": "INGRESS",
                      "action": "allow",
                      "description": "Allow HTTPS",
                      "match": {
                        "srcIpRanges": ["0.0.0.0/0"],
                        "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]
                      }
                    },
                    {
                      "priority": 1100,
                      "direction": "INGRESS",
                      "action": "allow",
                      "description": "Allow Threat Intel / FQDN",
                      "match": {
                        "srcFqdns": ["trusted.example.com"],
                        "layer4Configs": [{"ipProtocol": "tcp", "ports": ["8443"]}]
                      }
                    },
                    {
                      "priority": 2147483647,
                      "direction": "INGRESS",
                      "action": "goto_next",
                      "description": "default rule"
                    }
                  ]
                }
                """);

        regionalPolicyState = (ObjectNode) objectMapper.readTree("""
                {
                  "id": "9002",
                  "name": "regional-ngfw",
                  "description": "Regional NGFW",
                  "associations": [
                    {"name": "assoc-reg", "attachmentTarget": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/networks/default"}
                  ],
                  "rules": [
                    {
                      "priority": 500,
                      "direction": "EGRESS",
                      "action": "deny",
                      "description": "Deny Bad Egress",
                      "match": {
                        "destIpRanges": ["198.51.100.0/24"],
                        "layer4Configs": [{"ipProtocol": "tcp", "ports": ["25"]}, {"ipProtocol": "udp", "ports": ["53"]}]
                      }
                    }
                  ]
                }
                """);

        vpcFirewallsState = (ArrayNode) objectMapper.readTree("""
                [
                  {
                    "id": "5001",
                    "name": "default-allow-ssh",
                    "network": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/networks/default",
                    "direction": "INGRESS",
                    "priority": 1000,
                    "description": "Allow SSH from anywhere",
                    "disabled": false,
                    "sourceRanges": ["0.0.0.0/0"],
                    "targetTags": ["ssh-server"],
                    "allowed": [
                      {"IPProtocol": "tcp", "ports": ["22"]}
                    ]
                  },
                  {
                    "id": "5002",
                    "name": "default-deny-egress-smtp",
                    "network": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/networks/default",
                    "direction": "EGRESS",
                    "priority": 500,
                    "disabled": false,
                    "destinationRanges": ["198.51.100.0/24"],
                    "denied": [
                      {"IPProtocol": "tcp", "ports": ["25"]},
                      {"IPProtocol": "udp", "ports": ["53"]}
                    ]
                  }
                ]
                """);

        mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockServer.createContext("/token", exchange -> {
            sendJson(exchange, 200, "{\"access_token\":\"ya29.test_token\",\"expires_in\":3600}");
        });

        mockServer.createContext("/compute/v1/projects/demo-proj", exchange -> {
            if (forceOne401.compareAndSet(true, false)) {
                sendJson(exchange, 401, "{\"error\":{\"code\":401,\"message\":\"Invalid Credentials\"}}");
                return;
            }
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            if (!"Bearer ya29.test_token".equals(auth)) {
                sendJson(exchange, 401, "{\"error\":{\"code\":401,\"message\":\"Unauthorized\"}}");
                return;
            }

            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getRawQuery();
            String method = exchange.getRequestMethod();

            if (path.equals("/compute/v1/projects/demo-proj")) {
                if (projectGetForbidden.get()) {
                    sendJson(exchange, 403, "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"Permission denied\"}}");
                } else {
                    sendJson(exchange, 200, "{\"name\":\"demo-proj\"}");
                }
            } else if (path.equals("/compute/v1/projects/demo-proj/regions")) {
                sendJson(exchange, 200, "{\"items\":[{\"name\":\"us-central1\"},{\"name\":\"asia-east1\"}]}");
            } else if (path.equals("/compute/v1/projects/demo-proj/aggregated/instances")) {
                if (query != null && query.contains("pageToken=page2")) {
                    sendJson(exchange, 200, """
                            {
                              "items": {
                                "zones/asia-east1-b": {
                                  "instances": [
                                    {
                                      "id": "202",
                                      "name": "gce-custom-node",
                                      "zone": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/asia-east1-b",
                                      "status": "TERMINATED",
                                      "machineType": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/asia-east1-b/machineTypes/n2-custom-4-16384",
                                      "networkInterfaces": [
                                        {
                                          "network": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/networks/default",
                                          "networkIP": "10.140.0.3",
                                          "accessConfigs": [{"natIP": "34.80.10.20"}]
                                        }
                                      ],
                                      "disks": [{"boot": true, "diskSizeGb": "50", "licenses": ["https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12-bookworm"]}]
                                    }
                                  ]
                                }
                              }
                            }
                            """);
                } else {
                    sendJson(exchange, 200, """
                            {
                              "items": {
                                "zones/us-central1-a": {
                                  "instances": [
                                    {
                                      "id": "101",
                                      "name": "gce-web-1",
                                      "zone": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a",
                                      "status": "RUNNING",
                                      "machineType": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a/machineTypes/e2-medium",
                                      "networkInterfaces": [
                                        {
                                          "network": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/networks/default",
                                          "networkIP": "10.128.0.2",
                                          "accessConfigs": [{"natIP": "34.68.100.1"}],
                                          "ipv6AccessConfigs": [{"externalIpv6": "2600:1901:0:1::1"}]
                                        }
                                      ],
                                      "disks": [
                                        {"boot": true, "diskSizeGb": "30", "licenses": ["https://www.googleapis.com/compute/v1/projects/ubuntu-os-cloud/global/licenses/ubuntu-2404-lts"]},
                                        {"boot": false, "diskSizeGb": "70"}
                                      ]
                                    }
                                  ]
                                }
                              },
                              "nextPageToken": "page2"
                            }
                            """);
                }
            } else if (path.equals("/compute/v1/projects/demo-proj/zones/us-central1-a/machineTypes/e2-medium")) {
                sendJson(exchange, 200, "{\"name\":\"e2-medium\",\"guestCpus\":2,\"memoryMb\":4096}");
            } else if (path.startsWith("/compute/v1/projects/demo-proj/zones/us-central1-a/instances/gce-web-1/")) {
                lastPowerEndpoint.set(path.substring(path.lastIndexOf('/') + 1));
                sendJson(exchange, 200, "{\"name\":\"op-power\",\"status\":\"RUNNING\"}");
            } else if (path.equals("/compute/v1/projects/demo-proj/zones/us-central1-a/instances/gce-web-1")) {
                sendJson(exchange, 200, """
                        {
                          "id": "101",
                          "name": "gce-web-1",
                          "zone": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a",
                          "status": "RUNNING",
                          "machineType": "https://www.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a/machineTypes/e2-medium",
                          "networkInterfaces": [
                            {
                              "network": "https://www.googleapis.com/compute/v1/projects/demo-proj/global/networks/default",
                              "networkIP": "10.128.0.2",
                              "accessConfigs": [{"natIP": "34.68.100.1"}]
                            }
                          ],
                          "disks": [{"boot": true, "diskSizeGb": "30", "licenses": ["https://www.googleapis.com/compute/v1/projects/ubuntu-os-cloud/global/licenses/ubuntu-2404-lts"]}]
                        }
                        """);
            } else if (path.equals("/compute/v1/projects/demo-proj/aggregated/firewallPolicies")) {
                if (aggregatedPoliciesForbidden.get()) {
                    sendJson(exchange, 403, "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"Forbidden\"}}");
                    return;
                }
                ObjectNode wrapper = objectMapper.createObjectNode();
                ObjectNode items = wrapper.putObject("items");
                ObjectNode globalScope = items.putObject("global");
                ArrayNode globalArr = globalScope.putArray("firewallPolicies");
                globalArr.add(globalPolicyState);

                ObjectNode regionalScope = items.putObject("regions/us-central1");
                regionalScope.putArray("firewallPolicies").add(regionalPolicyState);
                sendJson(exchange, 200, objectMapper.writeValueAsString(wrapper));
            } else if (path.equals("/compute/v1/projects/demo-proj/global/firewallPolicies")
                    && "GET".equalsIgnoreCase(method)) {
                // Return summary without rules to verify detail fetch fallback
                ObjectNode summary = objectMapper.createObjectNode();
                summary.put("id", "9001");
                summary.put("name", "edge-ngfw-global");
                ObjectNode resp = objectMapper.createObjectNode();
                resp.putArray("items").add(summary);
                sendJson(exchange, 200, objectMapper.writeValueAsString(resp));
            } else if (path.equals("/compute/v1/projects/demo-proj/global/firewallPolicies/edge-ngfw-global")
                    && "GET".equalsIgnoreCase(method)) {
                sendJson(exchange, 200, objectMapper.writeValueAsString(globalPolicyState));
            } else if (path.equals("/compute/v1/projects/demo-proj/global/firewallPolicies/edge-ngfw-global/addRule")
                    && "POST".equalsIgnoreCase(method)) {
                JsonNode newRule = objectMapper.readTree(exchange.getRequestBody().readAllBytes());
                ((ArrayNode) globalPolicyState.path("rules")).add(newRule);
                operationPollCount.set(0);
                sendJson(exchange, 200, "{\"name\":\"op-add-rule\",\"status\":\"PENDING\"}");
            } else if (path.equals("/compute/v1/projects/demo-proj/global/operations/op-add-rule")) {
                int c = operationPollCount.incrementAndGet();
                String status = c >= 1 ? "DONE" : "RUNNING";
                sendJson(exchange, 200, "{\"name\":\"op-add-rule\",\"status\":\"" + status + "\"}");
            } else if (path.equals("/compute/v1/projects/demo-proj/global/firewallPolicies/edge-ngfw-global/patchRule")
                    && "POST".equalsIgnoreCase(method)) {
                int targetPriority = extractPriorityQuery(query);
                JsonNode patch = objectMapper.readTree(exchange.getRequestBody().readAllBytes());
                ArrayNode rules = (ArrayNode) globalPolicyState.path("rules");
                for (JsonNode r : rules) {
                    if (r.path("priority").asInt() == targetPriority && r instanceof ObjectNode obj) {
                        if (patch.has("action")) obj.put("action", patch.get("action").asText());
                        if (patch.has("description")) obj.put("description", patch.get("description").asText());
                        if (patch.has("match")) obj.set("match", patch.get("match"));
                        if (patch.has("disabled")) obj.put("disabled", patch.get("disabled").asBoolean());
                    }
                }
                sendJson(exchange, 200, "{\"name\":\"op-patch-rule\",\"status\":\"DONE\"}");
            } else if (path.equals("/compute/v1/projects/demo-proj/global/firewallPolicies/edge-ngfw-global/removeRule")
                    && "POST".equalsIgnoreCase(method)) {
                int targetPriority = extractPriorityQuery(query);
                ArrayNode rules = (ArrayNode) globalPolicyState.path("rules");
                for (int i = 0; i < rules.size(); i++) {
                    if (rules.get(i).path("priority").asInt() == targetPriority) {
                        rules.remove(i);
                        break;
                    }
                }
                sendJson(exchange, 200, "{\"name\":\"op-remove-rule\",\"status\":\"DONE\"}");
            } else if (path.equals("/compute/v1/projects/demo-proj/regions/us-central1/firewallPolicies/regional-ngfw")
                    && "GET".equalsIgnoreCase(method)) {
                sendJson(exchange, 200, objectMapper.writeValueAsString(regionalPolicyState));
            } else if (path.equals("/compute/v1/projects/demo-proj/regions/us-central1/firewallPolicies/regional-ngfw/addRule")
                    && "POST".equalsIgnoreCase(method)) {
                JsonNode newRule = objectMapper.readTree(exchange.getRequestBody().readAllBytes());
                ((ArrayNode) regionalPolicyState.path("rules")).add(newRule);
                sendJson(exchange, 200, "{\"name\":\"op-reg-add\",\"region\":\"https://www.googleapis.com/compute/v1/projects/demo-proj/regions/us-central1\",\"status\":\"DONE\"}");
            } else if (path.equals("/compute/v1/projects/demo-proj/regions/us-central1/firewallPolicies/regional-ngfw/removeRule")
                    && "POST".equalsIgnoreCase(method)) {
                int targetPriority = extractPriorityQuery(query);
                ArrayNode rules = (ArrayNode) regionalPolicyState.path("rules");
                for (int i = 0; i < rules.size(); i++) {
                    if (rules.get(i).path("priority").asInt() == targetPriority) {
                        rules.remove(i);
                        break;
                    }
                }
                sendJson(exchange, 200, "{\"name\":\"op-reg-del\",\"status\":\"DONE\"}");
            } else if (path.equals("/compute/v1/projects/demo-proj/global/firewalls")
                    && "GET".equalsIgnoreCase(method)) {
                if (!vpcFirewallsEnabled.get()) {
                    sendJson(exchange, 404, "{\"error\":{\"code\":404,\"message\":\"Not found: " + path + "\"}}");
                    return;
                }
                ObjectNode resp = objectMapper.createObjectNode();
                resp.set("items", vpcFirewallsState);
                sendJson(exchange, 200, objectMapper.writeValueAsString(resp));
            } else if (path.equals("/compute/v1/projects/demo-proj/global/firewalls")
                    && "POST".equalsIgnoreCase(method)) {
                ObjectNode newFw = (ObjectNode) objectMapper.readTree(exchange.getRequestBody().readAllBytes());
                vpcFirewallsState.add(newFw);
                vpcCreateCount.incrementAndGet();
                sendJson(exchange, 200, "{\"name\":\"op-vpc-fw-create\",\"status\":\"DONE\"}");
            } else if (path.startsWith("/compute/v1/projects/demo-proj/global/firewalls/")) {
                String fwName = path.substring("/compute/v1/projects/demo-proj/global/firewalls/".length());
                if ("GET".equalsIgnoreCase(method)) {
                    JsonNode found = findVpcFirewallByName(fwName);
                    if (found == null) {
                        sendJson(exchange, 404, "{\"error\":{\"code\":404,\"message\":\"Not found: " + fwName + "\"}}");
                    } else {
                        sendJson(exchange, 200, objectMapper.writeValueAsString(found));
                    }
                } else if ("PATCH".equalsIgnoreCase(method)) {
                    JsonNode patch = objectMapper.readTree(exchange.getRequestBody().readAllBytes());
                    JsonNode found = findVpcFirewallByName(fwName);
                    if (found instanceof ObjectNode obj) {
                        patch.fields().forEachRemaining(e -> obj.set(e.getKey(), e.getValue()));
                        sendJson(exchange, 200, "{\"name\":\"op-vpc-fw-patch\",\"status\":\"DONE\"}");
                    } else {
                        sendJson(exchange, 404, "{\"error\":{\"code\":404,\"message\":\"Not found: " + fwName + "\"}}");
                    }
                } else if ("DELETE".equalsIgnoreCase(method)) {
                    boolean removed = removeVpcFirewallByName(fwName);
                    if (removed) {
                        vpcDeleteCount.incrementAndGet();
                        sendJson(exchange, 200, "{\"name\":\"op-vpc-fw-delete\",\"status\":\"DONE\"}");
                    } else {
                        sendJson(exchange, 404, "{\"error\":{\"code\":404,\"message\":\"Not found: " + fwName + "\"}}");
                    }
                } else {
                    sendJson(exchange, 405, "{\"error\":{\"code\":405,\"message\":\"Method not allowed\"}}");
                }
            } else {
                sendJson(exchange, 404, "{\"error\":{\"code\":404,\"message\":\"Not found: " + path + "\"}}");
            }
        });
        mockServer.start();

        int port = mockServer.getAddress().getPort();
        CsmProperties props = new CsmProperties();
        props.getProviders().setGcpComputeBaseUrl("http://127.0.0.1:" + port + "/compute/v1");
        props.getProviders().setGcpTokenUriOverride("http://127.0.0.1:" + port + "/token");
        props.getProviders().setGcpOperationPollTimeoutMs(5000L);

        clientFactory = new ProxyHttpClientFactory(props);
        ProxyService stubProxyService = new ProxyService(null, null, null, clientFactory, null, null, props, objectMapper) {
            @Override
            public HttpClient getHttpClient(String proxyId) {
                return clientFactory.getDirectClient();
            }
        };
        GcpAuthClient authClient = new GcpAuthClient(stubProxyService, clientFactory, props, objectMapper);
        provider = new GcpComputeProvider(authClient, stubProxyService, clientFactory, props, objectMapper);
    }

    @AfterEach
    void tearDown() {
        if (mockServer != null) mockServer.stop(0);
        if (clientFactory != null) clientFactory.shutdown();
    }

    @Test
    void shouldValidateSyncAndMutateNgfwPolicies() {
        ProviderContext ctx = new ProviderContext(
                "acc_gcp",
                ProviderType.GCP,
                null,
                Map.of(
                        "clientEmail", "csm@demo-proj.iam.gserviceaccount.com",
                        "privateKey", privateKeyPem,
                        "privateKeyId", "kid_1",
                        "jsonProjectId", "demo-proj"
                ),
                Map.of("projectId", "demo-proj")
        );

        // 1. Validate normal + 403 fallback probe
        assertTrue(provider.validateCredentials(ctx).contains("demo-proj"));
        projectGetForbidden.set(true);
        assertTrue(provider.validateCredentials(ctx).contains("demo-proj"));
        projectGetForbidden.set(false);

        // 2. Regions list
        assertEquals(2, provider.listRegions(ctx).size());

        // 3. Sync across multiple pages/zones + global & regional NGFW policies
        forceOne401.set(true); // Verify automatic 401 token refresh retry
        CloudProviderSpi.SyncResult sync = provider.syncAll(ctx);
        assertEquals(2, sync.servers().size());

        var web1 = sync.servers().get(0);
        assertEquals("gcp_gce", web1.resourceKind());
        assertEquals("us-central1-a/gce-web-1", web1.remoteId());
        assertEquals("running", web1.status());
        assertEquals(2, web1.cpuCores());
        assertEquals(4096, web1.memoryMib());
        assertEquals(100, web1.diskGib());
        assertEquals("ubuntu-2404-lts", web1.osName());
        assertEquals("34.68.100.1", web1.ipv4Public());
        assertEquals("2600:1901:0:1::1", web1.ipv6Public());
        assertEquals("10.128.0.2", web1.ipv4Private());
        assertTrue(web1.securityGroupIds().contains("global/edge-ngfw-global"));
        assertTrue(web1.securityGroupIds().contains("regions/us-central1".replace("regions/", "") + "/regional-ngfw"));

        var customNode = sync.servers().get(1);
        assertEquals("stopped", customNode.status());
        assertEquals(4, customNode.cpuCores());
        assertEquals(16384, customNode.memoryMib());

        assertEquals(2, sync.securityGroups().size());
        var globalPolicy = sync.securityGroups().get(0);
        assertEquals("gcp_ngfw_policy", globalPolicy.resourceKind());
        assertEquals("global/edge-ngfw-global", globalPolicy.remoteId());
        assertEquals(2, globalPolicy.rules().size()); // System rule 2147483647 excluded
        assertEquals("goto_next", globalPolicy.defaultInboundPolicy());
        assertEquals("fqdn:trusted.example.com", globalPolicy.rules().get(1).remoteGroup());

        var regionalPolicy = sync.securityGroups().get(1);
        assertEquals("us-central1/regional-ngfw", regionalPolicy.remoteId());
        assertEquals("drop", regionalPolicy.rules().get(0).action());
        assertEquals("multi", regionalPolicy.rules().get(0).protocol());

        // 4. Power actions
        provider.executePowerAction(ctx, "gcp_gce", "us-central1-a/gce-web-1", "us-central1-a", PowerAction.STOP);
        assertEquals("stop", lastPowerEndpoint.get());
        provider.executePowerAction(ctx, "gcp_gce", "us-central1-a/gce-web-1", "us-central1-a", PowerAction.REBOOT);
        assertEquals("reset", lastPowerEndpoint.get());
        provider.executePowerAction(ctx, "gcp_gce", "us-central1-a/gce-web-1", "us-central1-a", PowerAction.START);
        assertEquals("start", lastPowerEndpoint.get());

        // 5. Refresh single server preserves NGFW policy links
        var refreshedSrv = provider.refreshServer(ctx, "gcp_gce", "us-central1-a/gce-web-1", "us-central1-a");
        assertEquals(2, refreshedSrv.securityGroupIds().size());

        // 6. Add rule with priority collision auto-resolution + operation polling
        RuleOperationResult addRes = provider.addRules(
                ctx,
                "gcp_ngfw_policy",
                "global/edge-ngfw-global",
                "global",
                List.of(new AddRuleCommand("inbound", "allow", "tcp", "22", "1.2.3.4/32", 1000, "Admin SSH"))
        );
        assertEquals(3, addRes.refreshedGroup().rules().size());
        assertFalse(addRes.warnings().isEmpty());
        assertEquals("1001", addRes.refreshedGroup().rules().get(2).ruleId());

        // 7. Update rule by priority (including multi-protocol support & toggle disabled/enabled)
        RuleOperationResult updRes = provider.updateRule(
                ctx,
                "gcp_ngfw_policy",
                "global/edge-ngfw-global",
                "global",
                "1001",
                new AddRuleCommand("inbound", "drop", "multi", "tcp:2222,2223; udp:5353", "5.6.7.8/32", 1001, "Deny Alt SSH")
        );
        assertEquals("drop", updRes.refreshedGroup().rules().get(2).action());
        assertEquals("multi", updRes.refreshedGroup().rules().get(2).protocol());
        assertEquals("tcp:2222,2223; udp:5353", updRes.refreshedGroup().rules().get(2).portRange());
        assertFalse(Boolean.TRUE.equals(updRes.refreshedGroup().rules().get(2).disabled()));

        RuleOperationResult disabledRes = provider.toggleRuleEnabled(
                ctx, "gcp_ngfw_policy", "global/edge-ngfw-global", "global", "1001", false);
        assertTrue(Boolean.TRUE.equals(disabledRes.refreshedGroup().rules().get(2).disabled()));
        assertEquals("Deny Alt SSH", disabledRes.refreshedGroup().rules().get(2).description());

        RuleOperationResult enabledRes = provider.toggleRuleEnabled(
                ctx, "gcp_ngfw_policy", "global/edge-ngfw-global", "global", "1001", true);
        assertFalse(Boolean.TRUE.equals(enabledRes.refreshedGroup().rules().get(2).disabled()));

        // 8. Delete rule by priority
        RuleOperationResult delRes = provider.deleteRule(
                ctx,
                "gcp_ngfw_policy",
                "global/edge-ngfw-global",
                "global",
                "inbound",
                "1001"
        );
        assertEquals(2, delRes.refreshedGroup().rules().size());

        // 9. Regional policy add & delete
        RuleOperationResult regAdd = provider.addRules(
                ctx,
                "gcp_ngfw_policy",
                "us-central1/regional-ngfw",
                "us-central1",
                List.of(new AddRuleCommand("inbound", "allow", "tcp", "80", "0.0.0.0/0", 600, "HTTP"))
        );
        assertEquals(2, regAdd.refreshedGroup().rules().size());
        RuleOperationResult regDel = provider.deleteRule(
                ctx,
                "gcp_ngfw_policy",
                "us-central1/regional-ngfw",
                "us-central1",
                "inbound",
                "600"
        );
        assertEquals(1, regDel.refreshedGroup().rules().size());

        // 10. Fallback to /global/firewallPolicies when aggregated/firewallPolicies is 403
        aggregatedPoliciesForbidden.set(true);
        CloudProviderSpi.SyncResult fallbackSync = provider.syncAll(ctx);
        assertEquals(1, fallbackSync.securityGroups().size());
        assertEquals("global/edge-ngfw-global", fallbackSync.securityGroups().get(0).remoteId());
        assertEquals(2, fallbackSync.securityGroups().get(0).rules().size());
        aggregatedPoliciesForbidden.set(false);

        // System rule cannot be deleted
        assertThrows(BizException.class, () -> provider.deleteRule(
                ctx, "gcp_ngfw_policy", "global/edge-ngfw-global", "global", "inbound", "2147483647"));
    }

    @Test
    void shouldSyncAndMutateVpcFirewallsAlongsideNgfwPolicies() {
        vpcFirewallsEnabled.set(true);
        ProviderContext ctx = new ProviderContext(
                "acc_gcp",
                ProviderType.GCP,
                null,
                Map.of(
                        "clientEmail", "csm@demo-proj.iam.gserviceaccount.com",
                        "privateKey", privateKeyPem,
                        "privateKeyId", "kid_1",
                        "jsonProjectId", "demo-proj"
                ),
                Map.of("projectId", "demo-proj")
        );

        // 1. Sync returns both NGFW policies (2) and VPC firewall group (1)
        CloudProviderSpi.SyncResult sync = provider.syncAll(ctx);
        assertEquals(3, sync.securityGroups().size());
        var vpcGroup = sync.securityGroups().stream()
                .filter(g -> GcpComputeProvider.KIND_VPC_FIREWALL.equals(g.resourceKind()))
                .findFirst()
                .orElseThrow();
        assertEquals("vpc/default", vpcGroup.remoteId());
        assertEquals("default", vpcGroup.name());
        assertEquals("global", vpcGroup.region());
        assertEquals("drop", vpcGroup.defaultInboundPolicy());
        assertEquals("allow", vpcGroup.defaultOutboundPolicy());
        assertEquals(2, vpcGroup.boundServerIds().size());
        assertEquals(2, vpcGroup.rules().size());
        // Sorted by priority asc: 500 first, 1000 second
        assertEquals("default-deny-egress-smtp", vpcGroup.rules().get(0).ruleId());
        assertEquals("drop", vpcGroup.rules().get(0).action());
        assertEquals("outbound", vpcGroup.rules().get(0).direction());
        assertEquals("multi", vpcGroup.rules().get(0).protocol());
        assertEquals("default-allow-ssh", vpcGroup.rules().get(1).ruleId());
        assertEquals("allow", vpcGroup.rules().get(1).action());
        assertEquals("22", vpcGroup.rules().get(1).portRange());

        // Server should link both NGFW policies and vpc/default
        var web1 = sync.servers().get(0);
        assertTrue(web1.securityGroupIds().contains("vpc/default"));
        var refreshedSrv = provider.refreshServer(ctx, "gcp_gce", "us-central1-a/gce-web-1", "us-central1-a");
        assertTrue(refreshedSrv.securityGroupIds().contains("vpc/default"));

        // 2. Add rule to VPC firewall
        RuleOperationResult addRes = provider.addRules(
                ctx,
                GcpComputeProvider.KIND_VPC_FIREWALL,
                "vpc/default",
                "global",
                List.of(new AddRuleCommand("inbound", "allow", "tcp", "443", "1.2.3.4/32", 900, "Allow HTTPS"))
        );
        assertEquals(3, addRes.refreshedGroup().rules().size());
        var addedRule = addRes.refreshedGroup().rules().stream()
                .filter(r -> "Allow HTTPS".equals(r.description()))
                .findFirst()
                .orElseThrow();
        assertTrue(addedRule.ruleId().startsWith("csm-"));
        assertEquals(900, addedRule.priority());

        // 3. Patch existing rule (same action: allow -> allow, updates priority & ports)
        int deletesBeforePatch = vpcDeleteCount.get();
        RuleOperationResult patchRes = provider.updateRule(
                ctx,
                GcpComputeProvider.KIND_VPC_FIREWALL,
                "vpc/default",
                "global",
                "default-allow-ssh",
                new AddRuleCommand("inbound", "allow", "tcp", "2222", "10.0.0.0/8", 800, "SSH Restricted")
        );
        assertEquals(deletesBeforePatch, vpcDeleteCount.get());
        assertTrue(patchRes.warnings().isEmpty());
        var patchedSsh = patchRes.refreshedGroup().rules().stream()
                .filter(r -> "default-allow-ssh".equals(r.ruleId()))
                .findFirst()
                .orElseThrow();
        assertEquals("2222", patchedSsh.portRange());
        assertEquals("10.0.0.0/8", patchedSsh.cidr());
        assertEquals(800, patchedSsh.priority());

        // 4. Update rule switching action (allow -> drop): triggers delete-old & create-new preserving targetTags
        int deletesBeforeSwitch = vpcDeleteCount.get();
        int createsBeforeSwitch = vpcCreateCount.get();
        RuleOperationResult switchRes = provider.updateRule(
                ctx,
                GcpComputeProvider.KIND_VPC_FIREWALL,
                "vpc/default",
                "global",
                "default-allow-ssh",
                new AddRuleCommand("inbound", "drop", "tcp", "2222", "10.0.0.0/8", 800, "Deny SSH")
        );
        assertEquals(deletesBeforeSwitch + 1, vpcDeleteCount.get());
        assertEquals(createsBeforeSwitch + 1, vpcCreateCount.get());
        assertFalse(switchRes.warnings().isEmpty());
        var switchedSsh = switchRes.refreshedGroup().rules().stream()
                .filter(r -> "default-allow-ssh".equals(r.ruleId()))
                .findFirst()
                .orElseThrow();
        assertEquals("drop", switchedSsh.action());
        assertEquals("Deny SSH", switchedSsh.description());
        // Verify preserved targetTags on recreated rule
        JsonNode rawRecreated = findVpcFirewallByName("default-allow-ssh");
        assertNotNull(rawRecreated);
        assertEquals("ssh-server", rawRecreated.path("targetTags").get(0).asText());

        // 5. Toggle enabled / disabled
        RuleOperationResult disabledRes = provider.toggleRuleEnabled(
                ctx, GcpComputeProvider.KIND_VPC_FIREWALL, "vpc/default", "global", "default-allow-ssh", false);
        assertTrue(disabledRes.refreshedGroup().rules().stream()
                .filter(r -> "default-allow-ssh".equals(r.ruleId()))
                .findFirst().orElseThrow().disabled());

        RuleOperationResult enabledRes = provider.toggleRuleEnabled(
                ctx, GcpComputeProvider.KIND_VPC_FIREWALL, "vpc/default", "global", "default-allow-ssh", true);
        assertFalse(enabledRes.refreshedGroup().rules().stream()
                .filter(r -> "default-allow-ssh".equals(r.ruleId()))
                .findFirst().orElseThrow().disabled());

        // 6. Delete rule
        RuleOperationResult delRes = provider.deleteRule(
                ctx, GcpComputeProvider.KIND_VPC_FIREWALL, "vpc/default", "global", "inbound", addedRule.ruleId());
        assertEquals(2, delRes.refreshedGroup().rules().size());
    }

    private JsonNode findVpcFirewallByName(String name) {
        for (JsonNode fw : vpcFirewallsState) {
            if (name.equals(fw.path("name").asText())) {
                return fw;
            }
        }
        return null;
    }

    private boolean removeVpcFirewallByName(String name) {
        for (int i = 0; i < vpcFirewallsState.size(); i++) {
            if (name.equals(vpcFirewallsState.get(i).path("name").asText())) {
                vpcFirewallsState.remove(i);
                return true;
            }
        }
        return false;
    }

    private static int extractPriorityQuery(String query) {
        if (query != null) {
            for (String p : query.split("&")) {
                String[] kv = p.split("=", 2);
                if (kv.length == 2 && "priority".equals(kv[0])) {
                    return Integer.parseInt(kv[1]);
                }
            }
        }
        return -1;
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
