package com.cloudserver.manager;

import com.cloudserver.manager.auth.TotpService;
import com.cloudserver.manager.vault.VaultService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SetupAndAuthIntegrationTest {

    @TempDir
    static Path tempDir;

    @DynamicPropertySource
    static void registerProps(DynamicPropertyRegistry registry) {
        registry.add("csm.data-dir", () -> tempDir.toAbsolutePath().toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TotpService totpService;

    @Autowired
    private VaultService vaultService;

    @Test
    void fullSetupLockPreAuthIsolationAndUnlockFlow() throws Exception {
        // 1. Before setup: system uninitialized, protected endpoint returns 401
        mockMvc.perform(get("/api/v1/system/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.initialized").value(false))
                .andExpect(jsonPath("$.data.vaultSealed").value(true));

        mockMvc.perform(get("/api/v1/security/overview"))
                .andExpect(status().isUnauthorized());

        // 2. Setup Step 1: init admin
        MvcResult initRes = mockMvc.perform(post("/api/v1/setup/init-admin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "admin",
                                "password", "MasterSecret!2026"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.setupToken").isNotEmpty())
                .andExpect(jsonPath("$.data.totpSetup.secret").isNotEmpty())
                .andReturn();

        JsonNode initData = objectMapper.readTree(initRes.getResponse().getContentAsString()).get("data");
        String setupToken = initData.get("setupToken").asText();
        String totpSecret = initData.get("totpSetup").get("secret").asText();

        // 3. Setup Step 2: bind TOTP
        String totpCode = totpService.generateCurrentCode(totpSecret);
        mockMvc.perform(post("/api/v1/setup/bind-totp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "code", totpCode
                        ))))
                .andExpect(status().isOk());

        // 4. Setup Step 3: complete setup & get recovery codes + session token
        MvcResult completeRes = mockMvc.perform(post("/api/v1/setup/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "clientType", "web",
                                "deviceName", "JUnit Browser"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.data.recoveryCodes.length()").value(8))
                .andReturn();

        JsonNode completeData = objectMapper.readTree(completeRes.getResponse().getContentAsString()).get("data");
        String token = completeData.get("accessToken").asText();
        String recoveryCode = completeData.get("recoveryCodes").get(0).asText();

        // 5. Setup endpoint must be permanently locked out after completion
        mockMvc.perform(post("/api/v1/setup/init-admin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "attacker",
                                "password", "AttackerPass123"
                        ))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ALREADY_INITIALIZED"));

        // 6. Anti-lockout guard: cannot disable TOTP when no passkeys exist
        mockMvc.perform(post("/api/v1/security/totp/disable")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "currentPassword", "MasterSecret!2026"
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("LAST_2FA_FACTOR"));

        // 7. Lock vault -> returns 423 VAULT_SEALED on protected endpoints
        mockMvc.perform(post("/api/v1/auth/vault/lock")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
        assertFalse(vaultService.isUnsealed());

        mockMvc.perform(get("/api/v1/security/overview")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isLocked())
                .andExpect(jsonPath("$.code").value("VAULT_SEALED"));

        // 8. Login Step 1 (valid password) MUST NOT unseal vault before Step 2
        MvcResult step1Res = mockMvc.perform(post("/api/v1/auth/login/step1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "admin",
                                "password", "MasterSecret!2026"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.preAuthToken").isNotEmpty())
                .andExpect(jsonPath("$.data.totpEnabled").value(true))
                .andReturn();

        assertFalse(vaultService.isUnsealed(), "Vault must stay sealed after step 1 before 2FA");
        String preAuthToken = objectMapper.readTree(step1Res.getResponse().getContentAsString())
                .get("data").get("preAuthToken").asText();

        // 9. Login Step 2 with recovery code unseals vault and returns valid token
        MvcResult step2Res = mockMvc.perform(post("/api/v1/auth/login/step2/totp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "preAuthToken", preAuthToken,
                                "recoveryCode", recoveryCode
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andReturn();

        assertTrue(vaultService.isUnsealed(), "Vault must be unsealed after step 2 passes");
        String newToken = objectMapper.readTree(step2Res.getResponse().getContentAsString())
                .get("data").get("accessToken").asText();

        // 10. Verify security overview & audit logs accessible
        mockMvc.perform(get("/api/v1/security/overview")
                        .header("Authorization", "Bearer " + newToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value("admin"))
                .andExpect(jsonPath("$.data.remainingRecoveryCodes").value(7))
                .andExpect(jsonPath("$.data.vaultUnsealed").value(true));

        mockMvc.perform(get("/api/v1/audit/logs?page=1&size=20")
                        .header("Authorization", "Bearer " + newToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").isNumber());
    }
}
