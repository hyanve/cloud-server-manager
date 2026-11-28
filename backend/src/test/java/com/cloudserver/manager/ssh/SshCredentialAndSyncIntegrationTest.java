package com.cloudserver.manager.ssh;

import com.cloudserver.manager.auth.TotpService;
import com.cloudserver.manager.ssh.entity.SshCredentialEntity;
import com.cloudserver.manager.ssh.mapper.SshCredentialMapper;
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
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SshCredentialAndSyncIntegrationTest {

    @TempDir
    static Path tempDir;

    private static HttpServer mockPh24Server;

    @BeforeAll
    static void startMockPh24() throws Exception {
        mockPh24Server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockPh24Server.createContext("/api/v1/projects/prj_ssh", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/api/v1/projects/prj_ssh")) {
                sendJson(exchange, 200, "{\"id\":\"prj_ssh\",\"name\":\"SSH Project\"}");
            } else if (path.equals("/api/v1/projects/prj_ssh/vps")) {
                sendJson(exchange, 200, """
                        {"data":[{"id":"vps_keep","hostname":"ssh-node","label":"SSH Node","state":"running","cores":2,"memory_mib":2048,"disk_gib":40,"os":"Debian 12","ipv4":"114.114.114.114","ipv6":null,"location_id":"loc_hk"}],"meta":{"limit":100,"has_more":false}}
                        """);
            } else if (path.equals("/api/v1/projects/prj_ssh/firewalls")) {
                sendJson(exchange, 200, "{\"data\":[],\"max\":10,\"meta\":{\"limit\":100,\"has_more\":false}}");
            } else {
                sendJson(exchange, 404, "{\"title\":\"Not Found\"}");
            }
        });
        mockPh24Server.start();
    }

    @AfterAll
    static void stopMockPh24() {
        if (mockPh24Server != null) {
            mockPh24Server.stop(0);
        }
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
    private SshCredentialMapper credentialMapper;

    @Test
    void shouldEncryptSshCredentialsPreserveSshConfigAcrossSyncAndClearOnDelete() throws Exception {
        String token = initAdminAndGetToken();

        // 1. Create password credential and verify secret is encrypted at rest
        MvcResult passRes = mockMvc.perform(post("/api/v1/ssh/credentials")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Root Pass",
                                "authType", "password",
                                "defaultUsername", "ubuntu",
                                "password", "super-secret-ssh-pass-999"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.name").value("Root Pass"))
                .andExpect(jsonPath("$.data.authType").value("password"))
                .andExpect(jsonPath("$.data.password").doesNotExist())
                .andReturn();
        String passId = objectMapper.readTree(passRes.getResponse().getContentAsString()).get("data").get("id").asText();

        SshCredentialEntity storedPass = credentialMapper.selectById(passId);
        assertNotNull(storedPass.getSecretEnc());
        assertFalse(new String(storedPass.getSecretEnc(), StandardCharsets.UTF_8).contains("super-secret-ssh-pass-999"));

        // 2. Generate Ed25519 credential
        MvcResult genRes = mockMvc.perform(post("/api/v1/ssh/credentials/generate")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Generated Ed25519",
                                "defaultUsername", "deploy"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.authType").value("private_key"))
                .andExpect(jsonPath("$.data.keyAlgorithm").value("ssh-ed25519"))
                .andExpect(jsonPath("$.data.fingerprint").isNotEmpty())
                .andReturn();
        String keyId = objectMapper.readTree(genRes.getResponse().getContentAsString()).get("data").get("id").asText();

        SshCredentialEntity storedKey = credentialMapper.selectById(keyId);
        assertFalse(new String(storedKey.getSecretEnc(), StandardCharsets.UTF_8).contains("BEGIN OPENSSH PRIVATE KEY"));

        // 3. Create ph24 account & sync server
        MvcResult accRes = mockMvc.perform(post("/api/v1/accounts")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "SSH Sync Account",
                                "providerType", "ph24",
                                "projectId", "prj_ssh",
                                "apiToken", "ph24_ssh_tok"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        String accountId = objectMapper.readTree(accRes.getResponse().getContentAsString()).get("data").get("id").asText();

        mockMvc.perform(post("/api/v1/accounts/" + accountId + "/sync")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.serversCount").value(1));

        MvcResult listBefore = mockMvc.perform(get("/api/v1/servers").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn();
        String serverId = objectMapper.readTree(listBefore.getResponse().getContentAsString()).get("data").get(0).get("id").asText();

        // 4. Save SSH config on synced server
        mockMvc.perform(put("/api/v1/servers/" + serverId + "/ssh-config")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "sshHostOverride", "10.8.0.5",
                                "sshPort", 2222,
                                "sshUsername", "deploy",
                                "sshCredentialId", keyId
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.sshConfigured").value(true))
                .andExpect(jsonPath("$.data.sshPort").value(2222))
                .andExpect(jsonPath("$.data.sshUsername").value("deploy"))
                .andExpect(jsonPath("$.data.sshCredentialName").value("Generated Ed25519"));

        // 5. Re-sync account and verify server ID & SSH config remain intact
        mockMvc.perform(post("/api/v1/accounts/" + accountId + "/sync")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/servers").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].id").value(serverId))
                .andExpect(jsonPath("$.data[0].sshHostOverride").value("10.8.0.5"))
                .andExpect(jsonPath("$.data[0].sshPort").value(2222))
                .andExpect(jsonPath("$.data[0].sshUsername").value("deploy"))
                .andExpect(jsonPath("$.data[0].sshCredentialId").value(keyId))
                .andExpect(jsonPath("$.data[0].sshConfigured").value(true));

        // 6. Delete credential and verify server reference is nulled out cleanly
        mockMvc.perform(delete("/api/v1/ssh/credentials/" + keyId)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/servers").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].sshCredentialId").value(org.hamcrest.Matchers.nullValue()))
                .andExpect(jsonPath("$.data[0].sshConfigured").value(false));
    }

    private String initAdminAndGetToken() throws Exception {
        MvcResult initRes = mockMvc.perform(post("/api/v1/setup/init-admin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "admin",
                                "password", "MasterPassword123!"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode data = objectMapper.readTree(initRes.getResponse().getContentAsString()).get("data");
        String setupToken = data.get("setupToken").asText();
        String totpSecret = data.get("totpSetup").get("secret").asText();

        String code = totpService.generateCurrentCode(totpSecret);
        mockMvc.perform(post("/api/v1/setup/bind-totp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "code", code
                        ))))
                .andExpect(status().isOk());

        MvcResult completeRes = mockMvc.perform(post("/api/v1/setup/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "clientType", "web",
                                "deviceName", "IntegrationTest"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(completeRes.getResponse().getContentAsString()).get("data").get("accessToken").asText();
    }

    private static void sendJson(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
