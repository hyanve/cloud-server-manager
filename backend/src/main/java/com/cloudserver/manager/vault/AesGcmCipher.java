package com.cloudserver.manager.vault;

import org.springframework.stereotype.Component;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Objects;

@Component
public class AesGcmCipher {

    private static final byte VERSION_1 = 0x01;
    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private final SecureRandom secureRandom = new SecureRandom();

    public byte[] encrypt(byte[] key32, String aad, byte[] plaintext) {
        Objects.requireNonNull(key32, "Encryption key is required");
        Objects.requireNonNull(plaintext, "Plaintext is required");
        if (aad == null || aad.isBlank()) {
            throw new IllegalArgumentException("AAD must not be blank");
        }
        if (key32.length != 32) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes");
        }

        byte[] iv = new byte[IV_LENGTH];
        secureRandom.nextBytes(iv);

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintext);

            byte[] out = new byte[1 + IV_LENGTH + ciphertext.length];
            out[0] = VERSION_1;
            System.arraycopy(iv, 0, out, 1, IV_LENGTH);
            System.arraycopy(ciphertext, 0, out, 1 + IV_LENGTH, ciphertext.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
    }

    public byte[] decrypt(byte[] key32, String aad, byte[] blob) {
        Objects.requireNonNull(key32, "Decryption key is required");
        Objects.requireNonNull(blob, "Ciphertext blob is required");
        if (aad == null || aad.isBlank()) {
            throw new IllegalArgumentException("AAD must not be blank");
        }
        if (key32.length != 32) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes");
        }
        if (blob.length < 1 + IV_LENGTH + 16) {
            throw new IllegalArgumentException("Ciphertext blob is too short");
        }
        if (blob[0] != VERSION_1) {
            throw new IllegalArgumentException("Unsupported ciphertext version: " + blob[0]);
        }

        byte[] iv = new byte[IV_LENGTH];
        System.arraycopy(blob, 1, iv, 0, IV_LENGTH);
        int cipherLen = blob.length - 1 - IV_LENGTH;

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(blob, 1 + IV_LENGTH, cipherLen);
        } catch (AEADBadTagException e) {
            throw new IllegalStateException("Ciphertext integrity or AAD verification failed", e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM decryption failed", e);
        }
    }
}
