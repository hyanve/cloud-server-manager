package com.cloudserver.manager.vault;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.vault.entity.VaultMetaEntity;
import com.cloudserver.manager.vault.mapper.VaultMetaMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class VaultServiceTest {

    private VaultService vaultService;
    private AtomicReference<VaultMetaEntity> metaStore;

    @BeforeEach
    void setUp() {
        metaStore = new AtomicReference<>();
        VaultMetaMapper stubMapper = (VaultMetaMapper) Proxy.newProxyInstance(
                VaultMetaMapper.class.getClassLoader(),
                new Class<?>[]{VaultMetaMapper.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "selectById" -> metaStore.get();
                    case "insert" -> {
                        metaStore.set((VaultMetaEntity) args[0]);
                        yield 1;
                    }
                    case "updateById" -> {
                        metaStore.set((VaultMetaEntity) args[0]);
                        yield 1;
                    }
                    default -> throw new UnsupportedOperationException(method.getName());
                }
        );

        CsmProperties props = new CsmProperties();
        props.getVault().setArgon2MemoryKb(4096);
        props.getVault().setArgon2Iterations(1);
        props.getVault().setArgon2Parallelism(1);

        vaultService = new VaultService(stubMapper, new CryptoKeyDeriver(), new AesGcmCipher(), props);
    }

    @Test
    void shouldEncryptDecryptAndEnforceAadAndSeal() {
        assertFalse(vaultService.isInitialized());
        assertFalse(vaultService.isUnsealed());

        String verifier = vaultService.initializeVault("StrongPass!123".toCharArray());
        assertNotNull(verifier);
        assertTrue(vaultService.isInitialized());
        assertTrue(vaultService.isUnsealed());

        byte[] encrypted = vaultService.encryptString("cloud_accounts:acc1:credentials", "{\"ak\":\"secret\"}");
        assertEquals("{\"ak\":\"secret\"}", vaultService.decryptString("cloud_accounts:acc1:credentials", encrypted));

        // Tampered AAD (cross-row substitution defense) must fail
        assertThrows(IllegalStateException.class,
                () -> vaultService.decryptString("cloud_accounts:acc2:credentials", encrypted));

        // Mutated ciphertext must fail
        byte[] corrupted = encrypted.clone();
        corrupted[corrupted.length - 1] ^= 0x01;
        assertThrows(IllegalStateException.class,
                () -> vaultService.decryptString("cloud_accounts:acc1:credentials", corrupted));

        // Seal wipes DEK and rejects encryption/decryption
        vaultService.seal();
        assertFalse(vaultService.isUnsealed());
        BizException sealedEx = assertThrows(BizException.class,
                () -> vaultService.decryptString("cloud_accounts:acc1:credentials", encrypted));
        assertEquals(ErrorCode.VAULT_SEALED, sealedEx.getErrorCode());

        // Wrong password rejected
        BizException badPassEx = assertThrows(BizException.class,
                () -> vaultService.verifyAndUnwrapDek("WrongPassword".toCharArray(), verifier));
        assertEquals(ErrorCode.INVALID_CREDENTIALS, badPassEx.getErrorCode());

        // Right password unwraps candidate DEK WITHOUT unsealing global vault
        byte[] candidateDek = vaultService.verifyAndUnwrapDek("StrongPass!123".toCharArray(), verifier);
        assertFalse(vaultService.isUnsealed());

        vaultService.unseal(candidateDek);
        assertTrue(vaultService.isUnsealed());
        assertEquals("{\"ak\":\"secret\"}", vaultService.decryptString("cloud_accounts:acc1:credentials", encrypted));
    }

    @Test
    void shouldRotateMasterPasswordWithoutReencryptingData() {
        String verifier1 = vaultService.initializeVault("OldMasterPass!1".toCharArray());
        byte[] ciphertext = vaultService.encrypt("users:u1:totp_secret", "JBSWY3DPEHPK3PXP".getBytes(StandardCharsets.UTF_8));

        String verifier2 = vaultService.rotateMasterPassword(
                "OldMasterPass!1".toCharArray(),
                verifier1,
                "NewMasterPass!2".toCharArray()
        );
        assertNotEquals(verifier1, verifier2);

        vaultService.seal();
        assertThrows(BizException.class,
                () -> vaultService.verifyAndUnwrapDek("OldMasterPass!1".toCharArray(), verifier2));

        byte[] dek = vaultService.verifyAndUnwrapDek("NewMasterPass!2".toCharArray(), verifier2);
        vaultService.unseal(dek);
        assertEquals("JBSWY3DPEHPK3PXP", vaultService.decryptString("users:u1:totp_secret", ciphertext));
    }
}
