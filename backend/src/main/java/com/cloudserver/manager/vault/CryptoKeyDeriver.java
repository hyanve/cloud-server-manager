package com.cloudserver.manager.vault;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

@Component
public class CryptoKeyDeriver {

    private static final byte[] INFO_KEK = "csm-vault-kek-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] INFO_AUTH = "csm-user-auth-v1".getBytes(StandardCharsets.UTF_8);

    private final Semaphore kdfSemaphore;
    private final long acquireTimeoutMs;

    public CryptoKeyDeriver() {
        this(2, 3000L);
    }

    @Autowired
    public CryptoKeyDeriver(CsmProperties properties) {
        this(
                Math.max(1, properties.getVault().getMaxConcurrentKdf()),
                Math.max(100L, properties.getVault().getKdfAcquireTimeoutMs())
        );
    }

    CryptoKeyDeriver(int maxConcurrentKdf, long acquireTimeoutMs) {
        this.kdfSemaphore = new Semaphore(Math.max(1, maxConcurrentKdf), true);
        this.acquireTimeoutMs = Math.max(10L, acquireTimeoutMs);
    }

    public DerivedKeys deriveKeys(char[] password, byte[] salt, int memoryKb, int iterations, int parallelism) {
        boolean acquired = false;
        try {
            acquired = kdfSemaphore.tryAcquire(acquireTimeoutMs, TimeUnit.MILLISECONDS);
            if (!acquired) {
                throw new BizException(ErrorCode.RATE_LIMITED, "Authentication service is busy, please try again shortly");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BizException(ErrorCode.RATE_LIMITED, "Authentication service is busy, please try again shortly");
        }

        byte[] passwordBytes = toUtf8Bytes(password);
        byte[] masterSeed = new byte[32];
        byte[] authKey = new byte[32];
        byte[] kek = new byte[32];
        try {
            Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withSalt(salt)
                    .withMemoryAsKB(memoryKb)
                    .withIterations(iterations)
                    .withParallelism(parallelism)
                    .build();
            Argon2BytesGenerator argon2 = new Argon2BytesGenerator();
            argon2.init(params);
            argon2.generateBytes(passwordBytes, masterSeed);

            expandHkdf(masterSeed, salt, INFO_KEK, kek);
            expandHkdf(masterSeed, salt, INFO_AUTH, authKey);

            byte[] verifierDigest = sha256(authKey);
            String authVerifier = Base64.getEncoder().encodeToString(verifierDigest);
            Arrays.fill(verifierDigest, (byte) 0);
            return new DerivedKeys(authVerifier, kek);
        } finally {
            kdfSemaphore.release();
            Arrays.fill(passwordBytes, (byte) 0);
            Arrays.fill(masterSeed, (byte) 0);
            Arrays.fill(authKey, (byte) 0);
        }
    }

    public boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    private void expandHkdf(byte[] ikm, byte[] salt, byte[] info, byte[] output) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(ikm, salt, info));
        hkdf.generateBytes(output, 0, output.length);
    }

    private byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private byte[] toUtf8Bytes(char[] chars) {
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] bytes = new byte[bb.remaining()];
        bb.get(bytes);
        if (bb.hasArray()) {
            Arrays.fill(bb.array(), (byte) 0);
        }
        return bytes;
    }

    public record DerivedKeys(String authVerifier, byte[] kek) {
        public void wipe() {
            if (kek != null) {
                Arrays.fill(kek, (byte) 0);
            }
        }
    }
}
