package com.cloudserver.manager.account;

import com.cloudserver.manager.account.entity.CloudAccountEntity;
import com.cloudserver.manager.account.mapper.CloudAccountMapper;
import com.cloudserver.manager.auth.TotpService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class GcpAccountIntegrationTest {

    @TempDir
    static Path tempDir;

    private static HttpServer mockGcpServer;
    private static String privateKeyPem;
    private static ObjectNode policyState;
    private static final ObjectMapper STATIC_MAPPER = new ObjectMapper();

    @BeforeAll
    static void startMockGcp() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        String b64Priv = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                .encodeToString(kp.getPrivate().getEncoded());
        privateKeyPem = "-----BEGIN PRIVATE KEY-----\n" + b64Priv + "\n-----END PRIVATE KEY-----\n";

        policyState = (ObjectNode) STATIC_MAPPER.readTree("""
                {
                  "id": "8801",
                  "name": "prod-ngfw",
                  "description": "Prod NGFW",
                  "associations": [
                    {"name": "assoc-1", "attachmentTarget": "https://www.googleapis.com/compute/v1/projects/gcp-prod-123/global/networks/default"}
                  ],
                  "rules": [
                    {
                      "priority": 1000,
                      "direction": "INGRESS",
                      "action": "allow",
                      "description": "HTTPS",
                      "match": {
                        "srcIpRanges": ["0.0.0.0/0"],
                        "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]
                      }
                    }
                  ]
                }
                """);

        mockGcpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockGcpServer.createContext("/token", exchange ->
                sendJson(exchange, 200, "{\"access_token\":\"ya29.e2e\",\"expires_in\":3600}"));
        mockGcpServer.createContext("/compute/v1/projects/gcp-prod-123", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getRawQuery();
            String method = exchange.getRequestMethod();

            if (path.equals("/compute/v1/projects/gcp-prod-123")) {
                sendJson(exchange, 200, "{\"name\":\"gcp-prod-123\"}");
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/aggregated/instances")) {
                sendJson(exchange, 200, """
                        {
                          "items": {
                            "zones/asia-northeast1-a": {
                              "instances": [
                                {
                                  "id": "555",
                                  "name": "tokyo-vm-1",
                                  "zone": "https://www.googleapis.com/compute/v1/projects/gcp-prod-123/zones/asia-northeast1-a",
                                  "status": "RUNNING",
                                  "machineType": "https://www.googleapis.com/compute/v1/projects/gcp-prod-123/zones/asia-northeast1-a/machineTypes/e2-custom-2-4096",
                                  "networkInterfaces": [
                                    {
                                      "network": "https://www.googleapis.com/compute/v1/projects/gcp-prod-123/global/networks/default",
                                      "networkIP": "10.146.0.2",
                                      "accessConfigs": [{"natIP": "114.114.114.114"}]
                                    }
                                  ],
                                  "disks": [{"boot": true, "diskSizeGb": "40", "licenses": ["https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12-bookworm"]}]
                                }
                              ]
                            }
                          }
                        }
                        """);
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/zones/asia-northeast1-a/instances/tokyo-vm-1")) {
                sendJson(exchange, 200, """
                        {
                          "id": "555",
                          "name": "tokyo-vm-1",
                          "zone": "https://www.googleapis.com/compute/v1/projects/gcp-prod-123/zones/asia-northeast1-a",
                          "status": "RUNNING",
                          "machineType": "https://www.googleapis.com/compute/v1/projects/gcp-prod-123/zones/asia-northeast1-a/machineTypes/e2-custom-2-4096",
                          "networkInterfaces": [{"network": "https://www.googleapis.com/compute/v1/projects/gcp-prod-123/global/networks/default", "networkIP": "10.146.0.2", "accessConfigs": [{"natIP": "114.114.114.114"}]}],
                          "disks": [{"boot": true, "diskSizeGb": "40"}]
                        }
                        """);
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/zones/asia-northeast1-a/instances/tokyo-vm-1/reset")) {
                sendJson(exchange, 200, "{\"name\":\"op-reset\",\"status\":\"DONE\"}");
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/aggregated/firewallPolicies")) {
                ObjectNode root = STATIC_MAPPER.createObjectNode();
                root.putObject("items").putObject("global").putArray("firewallPolicies").add(policyState);
                sendJson(exchange, 200, STATIC_MAPPER.writeValueAsString(root));
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/global/firewallPolicies/prod-ngfw")
                    && "GET".equalsIgnoreCase(method)) {
                sendJson(exchange, 200, STATIC_MAPPER.writeValueAsString(policyState));
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/global/firewallPolicies/prod-ngfw/addRule")
                    && "POST".equalsIgnoreCase(method)) {
                JsonNode newRule = STATIC_MAPPER.readTree(exchange.getRequestBody().readAllBytes());
                ((ArrayNode) policyState.path("rules")).add(newRule);
                sendJson(exchange, 200, "{\"name\":\"op-add\",\"status\":\"DONE\"}");
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/global/firewallPolicies/prod-ngfw/patchRule")
                    && "POST".equalsIgnoreCase(method)) {
                int targetPriority = Integer.parseInt(query.replace("priority=", ""));
                JsonNode patch = STATIC_MAPPER.readTree(exchange.getRequestBody().readAllBytes());
                for (JsonNode r : policyState.path("rules")) {
                    if (r.path("priority").asInt() == targetPriority && r instanceof ObjectNode obj) {
                        if (patch.has("disabled")) obj.put("disabled", patch.get("disabled").asBoolean());
                    }
                }
                sendJson(exchange, 200, "{\"name\":\"op-patch\",\"status\":\"DONE\"}");
            } else if (path.equals("/compute/v1/projects/gcp-prod-123/global/firewallPolicies/prod-ngfw/removeRule")
                    && "POST".equalsIgnoreCase(method)) {
                int targetPriority = Integer.parseInt(query.replace("priority=", ""));
                ArrayNode rules = (ArrayNode) policyState.path("rules");
                for (int i = 0; i < rules.size(); i++) {
                    if (rules.get(i).path("priority").asInt() == targetPriority) {
                        rules.remove(i);
                        break;
                    }
                }
                sendJson(exchange, 200, "{\"name\":\"op-del\",\"status\":\"DONE\"}");
            } else {
                sendJson(exchange, 404, "{}");
            }
        });
        mockGcpServer.start();
    }

    @AfterAll
    static void stopMockGcp() {
        if (mockGcpServer != null) mockGcpServer.stop(0);
    }

    @DynamicPropertySource
    static void registerProps(DynamicPropertyRegistry registry) {
        int port = mockGcpServer.getAddress().getPort();
        registry.add("csm.data-dir", () -> tempDir.toAbsolutePath().toString());
        registry.add("csm.providers.gcp-compute-base-url", () -> "http://127.0.0.1:" + port + "/compute/v1");
        registry.add("csm.providers.gcp-token-uri-override", () -> "http://127.0.0.1:" + port + "/token");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TotpService totpService;

    @Autowired
    private CloudAccountMapper accountMapper;

    @Test
    void fullGcpAccountSyncPowerAndNgfwFlow() throws Exception {
        String token = initAdminAndGetToken();

        String saJson = objectMapper.writeValueAsString(Map.of(
                "type", "service_account",
                "project_id", "gcp-prod-123",
                "private_key_id", "kid_e2e",
                "private_key", privateKeyPem,
                "client_email", "csm-runner@gcp-prod-123.iam.gserviceaccount.com",
                "token_uri", "https://oauth2.googleapis.com/token"
        ));

        // 1. Create GCP account without specifying projectId -> extracted from SA JSON & encrypted at rest
        MvcResult accRes = mockMvc.perform(post("/api/v1/accounts")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Tokyo GCP",
                                "providerType", "gcp",
                                "serviceAccountJson", saJson
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.providerType").value("gcp"))
                .andExpect(jsonPath("$.data.scope.projectId").value("gcp-prod-123"))
                .andExpect(jsonPath("$.data.maskedCredential").value("csm-****@gcp-prod-123.iam.gserviceaccount.com"))
                .andReturn();
        String accountId = objectMapper.readTree(accRes.getResponse().getContentAsString()).get("data").get("id").asText();

        CloudAccountEntity accDb = accountMapper.selectById(accountId);
        assertNotNull(accDb);
        assertFalse(new String(accDb.getCredentialsEnc(), StandardCharsets.UTF_8).contains("BEGIN PRIVATE KEY"));

        // 2. Test credentials & sync GCE + NGFW policy
        mockMvc.perform(post("/api/v1/accounts/" + accountId + "/test")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.valid").value(true));

        mockMvc.perform(post("/api/v1/accounts/" + accountId + "/sync")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.serversCount").value(1))
                .andExpect(jsonPath("$.data.securityGroupsCount").value(1));

        // 3. List servers & trigger reboot
        MvcResult srvRes = mockMvc.perform(get("/api/v1/servers")
                        .param("providerType", "gcp")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].resourceKind").value("gcp_gce"))
                .andExpect(jsonPath("$.data[0].name").value("tokyo-vm-1"))
                .andExpect(jsonPath("$.data[0].countryCode").value("CN"))
                .andReturn();
        String serverId = objectMapper.readTree(srvRes.getResponse().getContentAsString()).get("data").get(0).get("id").asText();

        mockMvc.perform(post("/api/v1/servers/" + serverId + "/power")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("action", "reboot"))))
                .andExpect(status().isOk());

        // 4. List NGFW policies, add rule & delete rule
        MvcResult sgRes = mockMvc.perform(get("/api/v1/security-groups")
                        .param("providerType", "gcp")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].resourceKind").value("gcp_ngfw_policy"))
                .andExpect(jsonPath("$.data[0].name").value("prod-ngfw"))
                .andReturn();
        String sgId = objectMapper.readTree(sgRes.getResponse().getContentAsString()).get("data").get(0).get("id").asText();

        mockMvc.perform(post("/api/v1/security-groups/" + sgId + "/rules")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "rules", List.of(
                                        Map.of("direction", "inbound", "action", "allow", "protocol", "tcp", "portRange", "22", "cidr", "8.8.8.8/32", "priority", 1010, "description", "SSH")
                                )
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.group.rules.length()").value(2));

        mockMvc.perform(patch("/api/v1/security-groups/" + sgId + "/rules/toggle")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("ruleId", "1010", "enabled", false))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.group.rules[1].disabled").value(true));

        mockMvc.perform(patch("/api/v1/security-groups/" + sgId + "/rules/toggle")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("ruleId", "1010", "enabled", true))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.group.rules[1].disabled").value(false));

        mockMvc.perform(delete("/api/v1/security-groups/" + sgId + "/rules")
                        .header("Authorization", "Bearer " + token)
                        .param("direction", "inbound")
                        .param("ruleId", "1010"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.group.rules.length()").value(1));
    }

    private String initAdminAndGetToken() throws Exception {
        MvcResult initRes = mockMvc.perform(post("/api/v1/setup/init-admin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "admin",
                                "password", "MasterSecret!2026"
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode initData = objectMapper.readTree(initRes.getResponse().getContentAsString()).get("data");
        String setupToken = initData.get("setupToken").asText();
        String secret = initData.get("totpSetup").get("secret").asText();

        mockMvc.perform(post("/api/v1/setup/bind-totp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "code", totpService.generateCurrentCode(secret)
                        ))))
                .andExpect(status().isOk());

        MvcResult completeRes = mockMvc.perform(post("/api/v1/setup/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "clientType", "web",
                                "deviceName", "JUnit"
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        return objectMapper.readTree(completeRes.getResponse().getContentAsString())
                .get("data").get("accessToken").asText();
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
