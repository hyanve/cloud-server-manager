package com.cloudserver.manager.security;

import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.auth.SessionService;
import com.cloudserver.manager.auth.TotpService;
import com.cloudserver.manager.auth.entity.UserEntity;
import com.cloudserver.manager.auth.mapper.UserMapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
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
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecuritySessionsAndAuditIntegrationTest {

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
    private SessionService sessionService;

    @Autowired
    private AuditService auditService;

    @Autowired
    private UserMapper userMapper;

    private static String token;
    private static String userId;
    private static String totpSecret;

    @BeforeEach
    void initAdmin() throws Exception {
        if (token == null) {
            token = initAdminAndGetToken();
            UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>().eq(UserEntity::getUsername, "admin"));
            assertNotNull(user);
            userId = user.getId();
        }
    }

    @Test
    void batchRevokeAndRevokeOtherSessionsKeepCurrentSessionAndAuditLogs() throws Exception {
        // Identify current session ID
        MvcResult initialSessionsRes = mockMvc.perform(get("/api/v1/security/sessions")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode initialSessions = objectMapper.readTree(initialSessionsRes.getResponse().getContentAsString()).get("data");
        assertEquals(1, initialSessions.size());
        String currentSessionId = initialSessions.get(0).get("id").asText();

        // Create 3 extra sessions
        SessionService.CreatedSession s1 = sessionService.createSession(userId, "web", "Device 1", "198.51.100.11");
        SessionService.CreatedSession s2 = sessionService.createSession(userId, "web", "Device 2", "198.51.100.12");
        SessionService.CreatedSession s3 = sessionService.createSession(userId, "web", "Device 3", "203.0.113.13");

        // Batch revoke s1, s2 AND include currentSessionId (must ignore currentSessionId)
        mockMvc.perform(post("/api/v1/security/sessions/batch-revoke")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "sessionIds", List.of(s1.sessionId(), s2.sessionId(), currentSessionId)
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.revokedCount").value(2));

        // Verify current session and s3 remain, s1 & s2 are gone
        MvcResult afterBatchRes = mockMvc.perform(get("/api/v1/security/sessions")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode afterBatch = objectMapper.readTree(afterBatchRes.getResponse().getContentAsString()).get("data");
        assertEquals(2, afterBatch.size());
        List<String> remainingIds = List.of(afterBatch.get(0).get("id").asText(), afterBatch.get(1).get("id").asText());
        assertTrue(remainingIds.contains(currentSessionId));
        assertTrue(remainingIds.contains(s3.sessionId()));

        // Verify batch audit log recorded
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("action", "security.session.batch_revoked")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(1));

        // Add another session s4 then test revoke-others
        sessionService.createSession(userId, "web", "Device 4", "203.0.113.14");
        mockMvc.perform(post("/api/v1/security/sessions/revoke-others")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.revokedCount").value(2));

        MvcResult afterOthersRes = mockMvc.perform(get("/api/v1/security/sessions")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode afterOthers = objectMapper.readTree(afterOthersRes.getResponse().getContentAsString()).get("data");
        assertEquals(1, afterOthers.size());
        assertEquals(currentSessionId, afterOthers.get(0).get("id").asText());
        assertTrue(afterOthers.get(0).get("current").asBoolean());

        // Verify revoke_others audit log recorded
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("action", "security.session.revoked_others")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(1));
    }

    @Test
    void auditLogsFilterByFuzzyClientIpTargetTypeKeywordAndTimeRange() throws Exception {
        long beforeSpecialLogs = System.currentTimeMillis();
        Thread.sleep(5);

        auditService.record(
                userId,
                "server.power",
                "server",
                "srv-alpha-001",
                "198.51.100.42",
                Map.of("action", "reboot", "note", "needle-in-detail")
        );
        auditService.record(
                userId,
                "proxy.tested",
                "proxy",
                "proxy-beta-999",
                "203.0.113.9",
                Map.of("latencyMs", 35)
        );
        Thread.sleep(5);
        long afterSpecialLogs = System.currentTimeMillis();

        // 1. Fuzzy clientIp match
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("clientIp", "198.51.100")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(1))
                .andExpect(jsonPath("$.data.items[0].targetId").value("srv-alpha-001"));

        // 2. targetType filter
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("targetType", "proxy")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(1))
                .andExpect(jsonPath("$.data.items[0].targetId").value("proxy-beta-999"));

        // 3. keyword matches targetId
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("keyword", "beta-999")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(1))
                .andExpect(jsonPath("$.data.items[0].clientIp").value("203.0.113.9"));

        // 4. keyword matches detailJson
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("keyword", "needle-in-detail")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(1))
                .andExpect(jsonPath("$.data.items[0].targetId").value("srv-alpha-001"));

        // 5. time range filter
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("startTime", String.valueOf(beforeSpecialLogs))
                        .param("endTime", String.valueOf(afterSpecialLogs))
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(2));
    }

    @Test
    void changePasswordRequires2faAndPreservesTotpWindowOnWrongPassword() throws Exception {
        // 1. Passkey options endpoint returns 400 when no passkeys exist
        mockMvc.perform(post("/api/v1/security/password/passkey-options")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());

        // 2. Missing 2FA must fail with 401 INVALID_2FA
        mockMvc.perform(post("/api/v1/security/password")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "currentPassword", "MasterSecret!2026",
                                "newPassword", "NewMasterSecret!2026"
                        ))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_2FA"));

        // 3. Invalid TOTP code must fail with 401 INVALID_2FA
        long w = totpService.currentWindow();
        String validCode = totpService.generateCode(totpSecret, w + 1);
        String invalidCode = "000000";
        while (invalidCode.equals(totpService.generateCode(totpSecret, w - 1))
                || invalidCode.equals(totpService.generateCode(totpSecret, w))
                || invalidCode.equals(validCode)) {
            invalidCode = String.valueOf(Integer.parseInt(invalidCode) + 1);
            invalidCode = String.format("%06d", Integer.parseInt(invalidCode));
        }

        mockMvc.perform(post("/api/v1/security/password")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "currentPassword", "MasterSecret!2026",
                                "newPassword", "NewMasterSecret!2026",
                                "totpCode", invalidCode
                        ))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_2FA"));

        // 4. Wrong current password + valid TOTP must fail with INVALID_CREDENTIALS and NOT consume TOTP window
        mockMvc.perform(post("/api/v1/security/password")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "currentPassword", "WrongPassword!2026",
                                "newPassword", "NewMasterSecret!2026",
                                "totpCode", validCode
                        ))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));

        // 5. Correct current password + same valid TOTP code succeeds and revokes other sessions
        sessionService.createSession(userId, "web", "Other Device", "198.51.100.77");
        mockMvc.perform(post("/api/v1/security/password")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "currentPassword", "MasterSecret!2026",
                                "newPassword", "NewMasterSecret!2026",
                                "totpCode", validCode
                        ))))
                .andExpect(status().isOk());

        // Only current session survives
        mockMvc.perform(get("/api/v1/security/sessions")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].current").value(true));

        // Login step1 works with new password
        mockMvc.perform(post("/api/v1/auth/login/step1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "admin",
                                "password", "NewMasterSecret!2026"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.preAuthToken").isNotEmpty());

        // Audit log contains security.password.changed with method=totp
        mockMvc.perform(get("/api/v1/audit/logs")
                        .param("action", "security.password.changed")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total").value(1));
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
        totpSecret = initData.get("totpSetup").get("secret").asText();

        mockMvc.perform(post("/api/v1/setup/bind-totp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "code", totpService.generateCurrentCode(totpSecret)
                        ))))
                .andExpect(status().isOk());

        MvcResult completeRes = mockMvc.perform(post("/api/v1/setup/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "clientType", "web",
                                "deviceName", "Current Browser"
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        return objectMapper.readTree(completeRes.getResponse().getContentAsString())
                .get("data").get("accessToken").asText();
    }
}
