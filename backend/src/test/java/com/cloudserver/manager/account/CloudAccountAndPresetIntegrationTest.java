package com.cloudserver.manager.account;

import com.cloudserver.manager.account.entity.CloudAccountEntity;
import com.cloudserver.manager.account.mapper.CloudAccountMapper;
import com.cloudserver.manager.auth.TotpService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class CloudAccountAndPresetIntegrationTest {

    @TempDir
    static Path tempDir;

    private static HttpServer mockPh24Server;
    private static String fwJson = """
            {
              "id":"fw_1","name":"prod-fw","description":"Prod",
              "inbound":{"policy":"drop","rules":[{"action":"allow","protocol":"tcp","port":"443","addresses":["any"],"description":"HTTPS"}]},
              "outbound":{"policy":"allow","rules":[]},
              "servers":[{"id":"vps_1","hostname":"app-01"}]
            }
            """;

    @BeforeAll
    static void startMockPh24() throws Exception {
        mockPh24Server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockPh24Server.createContext("/api/v1/projects/prj_demo", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/api/v1/projects/prj_demo")) {
                sendJson(exchange, 200, "{\"id\":\"prj_demo\",\"name\":\"Demo Project\"}");
            } else if (path.equals("/api/v1/projects/prj_demo/vps")) {
                sendJson(exchange, 200, """
                        {"data":[{"id":"vps_1","hostname":"app-01","label":"Web Node","state":"running","cores":2,"memory_mib":4096,"disk_gib":60,"os":"Ubuntu 24.04","ipv4":"114.114.114.114","ipv6":null,"location_id":"loc_fra"}],"meta":{"limit":100,"has_more":false}}
                        """);
            } else if (path.equals("/api/v1/projects/prj_demo/vps/vps_1")) {
                sendJson(exchange, 200, """
                        {"id":"vps_1","hostname":"app-01","label":"Web Node","state":"running","cores":2,"memory_mib":4096,"disk_gib":60,"os":"Ubuntu 24.04","ipv4":"114.114.114.114","ipv6":null,"location_id":"loc_fra"}
                        """);
            } else if (path.equals("/api/v1/projects/prj_demo/vps/vps_1/power")) {
                sendJson(exchange, 202, "{\"id\":\"vps_1\",\"subscription_id\":\"sub_1\",\"hostname\":\"app-01\"}");
            } else if (path.equals("/api/v1/projects/prj_demo/firewalls")) {
                sendJson(exchange, 200, "{\"data\":[{\"id\":\"fw_1\"}],\"max\":10,\"meta\":{\"limit\":100,\"has_more\":false}}");
            } else if (path.equals("/api/v1/projects/prj_demo/firewalls/fw_1")) {
                if ("PUT".equalsIgnoreCase(exchange.getRequestMethod())) {
                    String rawPut = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                    var node = (com.fasterxml.jackson.databind.node.ObjectNode) new ObjectMapper().readTree(rawPut);
                    node.put("id", "fw_1");
                    fwJson = node.toString();
                    sendJson(exchange, 200, "{\"saved\":true,\"lockout\":[],\"firewall\":" + fwJson + "}");
                } else {
                    sendJson(exchange, 200, fwJson);
                }
            } else {
                sendJson(exchange, 404, "{\"title\":\"Not Found\"}");
            }
        });
        mockPh24Server.start();
    }

    @AfterAll
    static void stopMockPh24() {
        if (mockPh24Server != null) mockPh24Server.stop(0);
    }

    @DynamicPropertySource
    static void registerProps(DynamicPropertyRegistry registry) {
        registry.add("csm.data-dir", () -> tempDir.toAbsolutePath().toString());
        registry.add("csm.providers.ph24-base-url",
                () -> "http://127.0.0.1:" + mockPh24Server.getAddress().getPort() + "/api/v1");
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
    void fullMultiCloudAccountSyncPowerSecurityGroupAndPresetFlow() throws Exception {
        String token = initAdminAndGetToken();

        // 1. Built-in presets exist and cannot be deleted
        mockMvc.perform(get("/api/v1/rule-presets")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(4));

        mockMvc.perform(delete("/api/v1/rule-presets/preset-web-standard")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());

        // 2. Create, update, delete custom preset
        MvcResult presetRes = mockMvc.perform(post("/api/v1/rule-presets")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "My Panel Ports",
                                "description", "Custom",
                                "rules", List.of(Map.of(
                                        "direction", "inbound",
                                        "action", "allow",
                                        "protocol", "tcp",
                                        "portRange", "8080",
                                        "cidr", "0.0.0.0/0",
                                        "priority", 1,
                                        "description", "Panel"
                                ))
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        String presetId = objectMapper.readTree(presetRes.getResponse().getContentAsString()).get("data").get("id").asText();

        mockMvc.perform(delete("/api/v1/rule-presets/" + presetId)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        // 3. Create ph24 cloud account & verify credentials encrypted at rest
        MvcResult accRes = mockMvc.perform(post("/api/v1/accounts")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Main ph24",
                                "providerType", "ph24",
                                "projectId", "prj_demo",
                                "apiToken", "ph24_super_secret_token"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.maskedCredential").value("ph24_sup****"))
                .andReturn();
        String accountId = objectMapper.readTree(accRes.getResponse().getContentAsString()).get("data").get("id").asText();

        CloudAccountEntity accDb = accountMapper.selectById(accountId);
        assertNotNull(accDb);
        assertFalse(new String(accDb.getCredentialsEnc(), StandardCharsets.UTF_8).contains("ph24_super_secret_token"));

        // 4. Test credentials & sync resources
        mockMvc.perform(post("/api/v1/accounts/" + accountId + "/test")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.valid").value(true));

        mockMvc.perform(post("/api/v1/accounts/" + accountId + "/sync")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.serversCount").value(1))
                .andExpect(jsonPath("$.data.securityGroupsCount").value(1));

        // 5. List servers & execute reboot
        MvcResult srvRes = mockMvc.perform(get("/api/v1/servers")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].name").value("Web Node"))
                .andExpect(jsonPath("$.data[0].countryCode").value("CN"))
                .andReturn();
        String serverId = objectMapper.readTree(srvRes.getResponse().getContentAsString()).get("data").get(0).get("id").asText();

        mockMvc.perform(post("/api/v1/servers/" + serverId + "/power")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("action", "reboot"))))
                .andExpect(status().isOk());

        // 6. List security groups, batch-add 2 visitor IP rules & delete 1 rule via query param
        MvcResult sgRes = mockMvc.perform(get("/api/v1/security-groups")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].name").value("prod-fw"))
                .andReturn();
        String sgId = objectMapper.readTree(sgRes.getResponse().getContentAsString()).get("data").get(0).get("id").asText();

        mockMvc.perform(post("/api/v1/security-groups/" + sgId + "/rules")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "rules", List.of(
                                        Map.of("direction", "inbound", "action", "allow", "protocol", "tcp", "portRange", "22", "cidr", "8.8.8.8/32", "priority", 1, "description", "SSH US"),
                                        Map.of("direction", "inbound", "action", "allow", "protocol", "tcp", "portRange", "22", "cidr", "1.1.1.1/32", "priority", 1, "description", "SSH AU")
                                )
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.group.rules.length()").value(3));

        mockMvc.perform(delete("/api/v1/security-groups/" + sgId + "/rules")
                        .header("Authorization", "Bearer " + token)
                        .param("direction", "inbound")
                        .param("ruleId", "vps:inbound:0"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.group.rules.length()").value(2));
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
