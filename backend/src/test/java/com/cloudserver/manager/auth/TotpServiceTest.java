package com.cloudserver.manager.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class TotpServiceTest {

    private TotpService totpService;

    @BeforeEach
    void setUp() {
        totpService = new TotpService(new ObjectMapper());
    }

    @Test
    void shouldVerifyTotpAndPreventSameWindowReplay() {
        String secret = totpService.generateBase32Secret();
        long currentWindow = totpService.currentWindow();
        String code = totpService.generateCode(secret, currentWindow);

        Long matched = totpService.verifyCode(secret, code, null);
        assertNotNull(matched);
        assertEquals(currentWindow, matched);

        // Replaying the same code in the same window must be rejected
        assertNull(totpService.verifyCode(secret, code, matched));

        // Invalid code rejected
        assertNull(totpService.verifyCode(secret, "000000", null));
        assertNull(totpService.verifyCode(secret, "abc", null));
    }

    @Test
    void shouldConsumeRecoveryCodeOnlyOnce() {
        List<String> codes = totpService.generateRecoveryCodes(8);
        assertEquals(8, codes.size());

        String json = totpService.hashRecoveryCodes(codes);
        assertEquals(8, totpService.countRemainingRecoveryCodes(json));

        String target = codes.get(0);
        String updated = totpService.consumeRecoveryCode(json, target.toLowerCase().replace("-", " "));
        assertNotNull(updated);
        assertEquals(7, totpService.countRemainingRecoveryCodes(updated));

        // Consuming the same recovery code again fails
        assertNull(totpService.consumeRecoveryCode(updated, target));
    }
}
