package com.cloudserver.manager.auth;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.vault.CryptoKeyDeriver;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class LoginRateLimitTest {

    @Test
    void ipSlidingWindowBlocksAndClearsProperly() {
        CsmProperties props = new CsmProperties();
        props.getAuth().setIpMaxFailures(3);
        props.getAuth().setAccountMaxFailures(50);
        props.getAuth().setGlobalMaxFailures(50);
        PreAuthSessionStore store = new PreAuthSessionStore(props);

        store.recordFailure("192.0.2.10", "admin");
        store.recordFailure("192.0.2.10", "admin");
        store.checkRateLimit("192.0.2.10", "admin");

        store.recordFailure("192.0.2.10", "admin");
        BizException ex = assertThrows(BizException.class, () -> store.checkRateLimit("192.0.2.10", "admin"));
        assertEquals(ErrorCode.RATE_LIMITED, ex.getErrorCode());

        store.clearFailures("192.0.2.10", "admin");
        assertDoesNotThrow(() -> store.checkRateLimit("192.0.2.10", "admin"));
    }

    @Test
    void accountCooldownBlocksEvenAcrossRotatedIps() {
        CsmProperties props = new CsmProperties();
        props.getAuth().setIpMaxFailures(50);
        props.getAuth().setAccountMaxFailures(4);
        props.getAuth().setAccountCooldownSeconds(600);
        props.getAuth().setGlobalMaxFailures(100);
        PreAuthSessionStore store = new PreAuthSessionStore(props);

        for (int i = 0; i < 4; i++) {
            store.recordFailure("198.51.100." + i, "Admin ");
        }

        BizException ex = assertThrows(BizException.class, () -> store.checkRateLimit("203.0.113.99", "admin"));
        assertEquals(ErrorCode.RATE_LIMITED, ex.getErrorCode());
        assertDoesNotThrow(() -> store.checkRateLimit("203.0.113.99", "otherUser"));
    }

    @Test
    void globalCooldownBlocksEvenAcrossRotatedIpsAndUsernames() {
        CsmProperties props = new CsmProperties();
        props.getAuth().setIpMaxFailures(50);
        props.getAuth().setAccountMaxFailures(50);
        props.getAuth().setGlobalMaxFailures(5);
        props.getAuth().setGlobalCooldownSeconds(600);
        PreAuthSessionStore store = new PreAuthSessionStore(props);

        for (int i = 0; i < 5; i++) {
            store.recordFailure("198.51.100." + i, "user" + i);
        }

        BizException ex = assertThrows(BizException.class, () -> store.checkRateLimit("203.0.113.77", "brandNewUser"));
        assertEquals(ErrorCode.RATE_LIMITED, ex.getErrorCode());
    }

    @Test
    void preAuthTokenRevokesAndWipesDekAfterMaxFailures() {
        CsmProperties props = new CsmProperties();
        props.getAuth().setMaxPreAuthFailures(5);
        PreAuthSessionStore store = new PreAuthSessionStore(props);

        byte[] candidateDek = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        String token = store.create("user-1", candidateDek);
        PreAuthSessionStore.PreAuthContext ctx = store.getRequired(token);

        for (int i = 0; i < 4; i++) {
            assertFalse(store.recordPreAuthFailure(token));
            assertNotNull(store.getRequired(token));
        }

        assertTrue(store.recordPreAuthFailure(token));
        BizException ex = assertThrows(BizException.class, () -> store.getRequired(token));
        assertEquals(ErrorCode.PRE_AUTH_EXPIRED, ex.getErrorCode());
        assertArrayEquals(new byte[32], ctx.candidateDek());
    }

    @Test
    void clientIpResolverIgnoresSpoofedProxyHeaders() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("198.51.100.42");
        request.addHeader("X-Forwarded-For", "1.2.3.4, 5.6.7.8");
        request.addHeader("X-Real-IP", "9.9.9.9");

        assertEquals("198.51.100.42", ClientIpResolver.resolve(request));
    }

    @Test
    void cryptoKeyDeriverSemaphoreRejectsExcessConcurrentCallers() throws Exception {
        CsmProperties props = new CsmProperties();
        props.getVault().setMaxConcurrentKdf(1);
        props.getVault().setKdfAcquireTimeoutMs(100);
        CryptoKeyDeriver deriver = new CryptoKeyDeriver(props);

        byte[] salt = new byte[16];
        CountDownLatch started = new CountDownLatch(1);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            // Memory-hard Argon2id (64MB, 6 iterations) holds the single permit longer than 100ms
            Future<CryptoKeyDeriver.DerivedKeys> first = executor.submit(() -> {
                started.countDown();
                return deriver.deriveKeys("MasterSecret!2026".toCharArray(), salt, 65536, 6, 1);
            });

            assertTrue(started.await(2, TimeUnit.SECONDS));
            Thread.sleep(20);

            BizException secondEx = assertThrows(
                    BizException.class,
                    () -> deriver.deriveKeys("MasterSecret!2026".toCharArray(), salt, 4096, 1, 1)
            );
            assertEquals(ErrorCode.RATE_LIMITED, secondEx.getErrorCode());

            CryptoKeyDeriver.DerivedKeys keys = first.get(15, TimeUnit.SECONDS);
            assertNotNull(keys);
            keys.wipe();
        } finally {
            executor.shutdownNow();
        }
    }
}
