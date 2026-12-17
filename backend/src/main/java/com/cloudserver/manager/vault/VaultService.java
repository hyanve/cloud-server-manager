package com.cloudserver.manager.vault;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.vault.entity.VaultMetaEntity;
import com.cloudserver.manager.vault.mapper.VaultMetaMapper;
import jakarta.annotation.PreDestroy;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.locks.ReentrantReadWriteLock;

@Service
public class VaultService {

    private static final int META_ROW_ID = 1;
    private static final String DEK_WRAP_AAD = "vault_meta:1:dek";

    private final VaultMetaMapper vaultMetaMapper;
    private final CryptoKeyDeriver keyDeriver;
    private final AesGcmCipher aesGcmCipher;
    private final CsmProperties properties;
    private final SecureRandom secureRandom = new SecureRandom();
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    private byte[] activeDek;

    public VaultService(
            VaultMetaMapper vaultMetaMapper,
            CryptoKeyDeriver keyDeriver,
            AesGcmCipher aesGcmCipher,
            CsmProperties properties
    ) {
        this.vaultMetaMapper = vaultMetaMapper;
        this.keyDeriver = keyDeriver;
        this.aesGcmCipher = aesGcmCipher;
        this.properties = properties;
    }

    public boolean isInitialized() {
        return vaultMetaMapper.selectById(META_ROW_ID) != null;
    }

    public boolean isUnsealed() {
        lock.readLock().lock();
        try {
            return activeDek != null;
        } finally {
            lock.readLock().unlock();
        }
    }

    public String initializeVault(char[] masterPassword) {
        byte[] salt = new byte[16];
        byte[] dek = new byte[32];
        secureRandom.nextBytes(salt);
        secureRandom.nextBytes(dek);

        CsmProperties.Vault cfg = properties.getVault();
        CryptoKeyDeriver.DerivedKeys derived = keyDeriver.deriveKeys(
                masterPassword,
                salt,
                cfg.getArgon2MemoryKb(),
                cfg.getArgon2Iterations(),
                cfg.getArgon2Parallelism()
        );

        try {
            byte[] wrappedDek = aesGcmCipher.encrypt(derived.kek(), DEK_WRAP_AAD, dek);

            VaultMetaEntity entity = new VaultMetaEntity();
            entity.setId(META_ROW_ID);
            entity.setKdfSalt(salt);
            entity.setKdfMemoryKb(cfg.getArgon2MemoryKb());
            entity.setKdfIterations(cfg.getArgon2Iterations());
            entity.setKdfParallelism(cfg.getArgon2Parallelism());
            entity.setWrappedDek(wrappedDek);
            entity.setUpdatedAt(System.currentTimeMillis());

            if (vaultMetaMapper.selectById(META_ROW_ID) == null) {
                vaultMetaMapper.insert(entity);
            } else {
                vaultMetaMapper.updateById(entity);
            }

            unseal(dek);
            return derived.authVerifier();
        } finally {
            derived.wipe();
            Arrays.fill(dek, (byte) 0);
        }
    }

    /**
     * Verifies password against stored verifier and unwraps a temporary candidate DEK
     * without changing the global sealed/unsealed state of the vault.
     */
    public byte[] verifyAndUnwrapDek(char[] password, String expectedAuthVerifier) {
        VaultMetaEntity meta = vaultMetaMapper.selectById(META_ROW_ID);
        if (meta == null) {
            throw new BizException(ErrorCode.UNINITIALIZED);
        }

        CryptoKeyDeriver.DerivedKeys derived = keyDeriver.deriveKeys(
                password,
                meta.getKdfSalt(),
                meta.getKdfMemoryKb(),
                meta.getKdfIterations(),
                meta.getKdfParallelism()
        );
        try {
            if (!keyDeriver.constantTimeEquals(derived.authVerifier(), expectedAuthVerifier)) {
                throw new BizException(ErrorCode.INVALID_CREDENTIALS);
            }
            return aesGcmCipher.decrypt(derived.kek(), DEK_WRAP_AAD, meta.getWrappedDek());
        } catch (IllegalStateException e) {
            throw new BizException(ErrorCode.INVALID_CREDENTIALS);
        } finally {
            derived.wipe();
        }
    }

    /**
     * Performs a full Argon2id key derivation when a username is not found so
     * response timing matches an existing-user password check.
     */
    public void performDummyVerification(char[] password) {
        VaultMetaEntity meta = vaultMetaMapper.selectById(META_ROW_ID);
        if (meta == null) {
            return;
        }
        CryptoKeyDeriver.DerivedKeys derived = keyDeriver.deriveKeys(
                password,
                meta.getKdfSalt(),
                meta.getKdfMemoryKb(),
                meta.getKdfIterations(),
                meta.getKdfParallelism()
        );
        derived.wipe();
    }

    public void unseal(byte[] dek) {
        if (dek == null || dek.length != 32) {
            throw new IllegalArgumentException("Invalid DEK");
        }
        lock.writeLock().lock();
        try {
            if (activeDek != null) {
                Arrays.fill(activeDek, (byte) 0);
            }
            activeDek = dek.clone();
        } finally {
            lock.writeLock().unlock();
        }
    }

    @PreDestroy
    public void seal() {
        lock.writeLock().lock();
        try {
            if (activeDek != null) {
                Arrays.fill(activeDek, (byte) 0);
                activeDek = null;
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public byte[] encrypt(String aad, byte[] plaintext) {
        lock.readLock().lock();
        try {
            if (activeDek == null) {
                throw new BizException(ErrorCode.VAULT_SEALED);
            }
            return aesGcmCipher.encrypt(activeDek, aad, plaintext);
        } finally {
            lock.readLock().unlock();
        }
    }

    public byte[] decrypt(String aad, byte[] ciphertext) {
        lock.readLock().lock();
        try {
            if (activeDek == null) {
                throw new BizException(ErrorCode.VAULT_SEALED);
            }
            return aesGcmCipher.decrypt(activeDek, aad, ciphertext);
        } finally {
            lock.readLock().unlock();
        }
    }

    public byte[] encryptString(String aad, String plaintext) {
        return encrypt(aad, plaintext.getBytes(StandardCharsets.UTF_8));
    }

    public String decryptString(String aad, byte[] ciphertext) {
        byte[] bytes = decrypt(aad, ciphertext);
        try {
            return new String(bytes, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public byte[] decryptWithKey(byte[] dek, String aad, byte[] ciphertext) {
        return aesGcmCipher.decrypt(dek, aad, ciphertext);
    }

    public String decryptStringWithKey(byte[] dek, String aad, byte[] ciphertext) {
        byte[] bytes = decryptWithKey(dek, aad, ciphertext);
        try {
            return new String(bytes, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public String rotateMasterPassword(char[] currentPassword, String currentVerifier, char[] newPassword) {
        byte[] dek = verifyAndUnwrapDek(currentPassword, currentVerifier);
        try {
            return rotateMasterPasswordWithDek(dek, newPassword);
        } finally {
            Arrays.fill(dek, (byte) 0);
        }
    }

    public String rotateMasterPasswordWithDek(byte[] dek, char[] newPassword) {
        byte[] newSalt = new byte[16];
        secureRandom.nextBytes(newSalt);

        CsmProperties.Vault cfg = properties.getVault();
        CryptoKeyDeriver.DerivedKeys newDerived = keyDeriver.deriveKeys(
                newPassword,
                newSalt,
                cfg.getArgon2MemoryKb(),
                cfg.getArgon2Iterations(),
                cfg.getArgon2Parallelism()
        );
        try {
            byte[] newWrappedDek = aesGcmCipher.encrypt(newDerived.kek(), DEK_WRAP_AAD, dek);

            VaultMetaEntity updated = new VaultMetaEntity();
            updated.setId(META_ROW_ID);
            updated.setKdfSalt(newSalt);
            updated.setKdfMemoryKb(cfg.getArgon2MemoryKb());
            updated.setKdfIterations(cfg.getArgon2Iterations());
            updated.setKdfParallelism(cfg.getArgon2Parallelism());
            updated.setWrappedDek(newWrappedDek);
            updated.setUpdatedAt(System.currentTimeMillis());
            vaultMetaMapper.updateById(updated);

            unseal(dek);
            return newDerived.authVerifier();
        } finally {
            newDerived.wipe();
        }
    }
}
