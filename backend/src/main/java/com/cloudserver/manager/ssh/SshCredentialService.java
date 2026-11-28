package com.cloudserver.manager.ssh;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.compute.entity.ServerInstanceEntity;
import com.cloudserver.manager.compute.mapper.ServerInstanceMapper;
import com.cloudserver.manager.ssh.entity.SshCredentialEntity;
import com.cloudserver.manager.ssh.mapper.SshCredentialMapper;
import com.cloudserver.manager.vault.VaultService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyPair;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

@Service
public class SshCredentialService {

    public static final String AUTH_PASSWORD = "password";
    public static final String AUTH_PRIVATE_KEY = "private_key";

    private final SshCredentialMapper credentialMapper;
    private final ServerInstanceMapper serverMapper;
    private final VaultService vaultService;
    private final SshKeyParser keyParser;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public SshCredentialService(
            SshCredentialMapper credentialMapper,
            ServerInstanceMapper serverMapper,
            VaultService vaultService,
            SshKeyParser keyParser,
            AuditService auditService,
            ObjectMapper objectMapper
    ) {
        this.credentialMapper = credentialMapper;
        this.serverMapper = serverMapper;
        this.vaultService = vaultService;
        this.keyParser = keyParser;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    public List<SshCredentialView> listAll() {
        List<SshCredentialEntity> entities = credentialMapper.selectList(
                new LambdaQueryWrapper<SshCredentialEntity>()
                        .orderByDesc(SshCredentialEntity::getUpdatedAt)
        );
        return entities.stream().map(this::toView).toList();
    }

    public SshCredentialEntity requireEntity(String id) {
        SshCredentialEntity entity = credentialMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "SSH credential not found");
        }
        return entity;
    }

    @Transactional
    public SshCredentialView create(SaveRequest req, String userId, String clientIp) {
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, null);

        String authType = normalizeAuthType(req.authType());
        String id = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();

        SshCredentialEntity entity = new SshCredentialEntity();
        entity.setId(id);
        entity.setName(cleanName);
        entity.setAuthType(authType);
        entity.setDefaultUsername(trimToNull(req.defaultUsername()));
        entity.setDescription(trimToNull(req.description()));
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);

        applySecretPayload(entity, authType, req, true);
        credentialMapper.insert(entity);

        auditService.record(
                userId,
                "ssh_credential.created",
                "ssh_credential",
                id,
                clientIp,
                Map.of("name", cleanName, "authType", authType)
        );
        return toView(entity);
    }

    @Transactional
    public SshCredentialView generateEd25519(GenerateRequest req, String userId, String clientIp) {
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, null);

        String comment = trimToNull(req.comment());
        if (comment == null) {
            comment = cleanName + "@cloud-server-manager";
        }
        SshKeyParser.GeneratedKeyPair generated = keyParser.generateEd25519KeyPair(comment);

        String id = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();

        SshCredentialEntity entity = new SshCredentialEntity();
        entity.setId(id);
        entity.setName(cleanName);
        entity.setAuthType(AUTH_PRIVATE_KEY);
        entity.setDefaultUsername(trimToNull(req.defaultUsername()));
        entity.setDescription(trimToNull(req.description()));
        entity.setPublicKey(generated.publicKey());
        entity.setKeyAlgorithm(generated.keyAlgorithm());
        entity.setFingerprint(generated.fingerprint());
        entity.setSecretEnc(encryptSecret(id, new SshSecretPayload(null, generated.privateKeyPem(), null)));
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        credentialMapper.insert(entity);

        auditService.record(
                userId,
                "ssh_credential.generated",
                "ssh_credential",
                id,
                clientIp,
                Map.of("name", cleanName, "algorithm", generated.keyAlgorithm(), "fingerprint", generated.fingerprint())
        );
        return toView(entity);
    }

    @Transactional
    public SshCredentialView update(String id, SaveRequest req, String userId, String clientIp) {
        SshCredentialEntity existing = requireEntity(id);
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, id);

        String authType = normalizeAuthType(req.authType());
        boolean authTypeChanged = !authType.equals(existing.getAuthType());

        SshCredentialEntity updated = new SshCredentialEntity();
        updated.setId(id);
        updated.setName(cleanName);
        updated.setAuthType(authType);
        updated.setDefaultUsername(trimToNull(req.defaultUsername()));
        updated.setDescription(trimToNull(req.description()));
        updated.setSecretEnc(existing.getSecretEnc());
        updated.setPublicKey(existing.getPublicKey());
        updated.setKeyAlgorithm(existing.getKeyAlgorithm());
        updated.setFingerprint(existing.getFingerprint());
        updated.setCreatedAt(existing.getCreatedAt());
        updated.setUpdatedAt(System.currentTimeMillis());

        applySecretPayload(updated, authType, req, authTypeChanged);
        credentialMapper.update(
                null,
                new LambdaUpdateWrapper<SshCredentialEntity>()
                        .eq(SshCredentialEntity::getId, id)
                        .set(SshCredentialEntity::getName, updated.getName())
                        .set(SshCredentialEntity::getAuthType, updated.getAuthType())
                        .set(SshCredentialEntity::getDefaultUsername, updated.getDefaultUsername())
                        .set(SshCredentialEntity::getDescription, updated.getDescription())
                        .set(SshCredentialEntity::getSecretEnc, updated.getSecretEnc())
                        .set(SshCredentialEntity::getPublicKey, updated.getPublicKey())
                        .set(SshCredentialEntity::getKeyAlgorithm, updated.getKeyAlgorithm())
                        .set(SshCredentialEntity::getFingerprint, updated.getFingerprint())
                        .set(SshCredentialEntity::getUpdatedAt, updated.getUpdatedAt())
        );

        auditService.record(
                userId,
                "ssh_credential.updated",
                "ssh_credential",
                id,
                clientIp,
                Map.of("name", cleanName, "authType", authType)
        );
        return toView(requireEntity(id));
    }

    @Transactional
    public void delete(String id, String userId, String clientIp) {
        SshCredentialEntity existing = requireEntity(id);
        serverMapper.update(
                null,
                new LambdaUpdateWrapper<ServerInstanceEntity>()
                        .eq(ServerInstanceEntity::getSshCredentialId, id)
                        .set(ServerInstanceEntity::getSshCredentialId, null)
        );
        credentialMapper.deleteById(id);
        auditService.record(
                userId,
                "ssh_credential.deleted",
                "ssh_credential",
                id,
                clientIp,
                Map.of("name", existing.getName())
        );
    }

    public DecryptedSshSecret resolveDecryptedSecret(String id) {
        SshCredentialEntity entity = requireEntity(id);
        SshSecretPayload payload = decryptSecret(entity);
        if (AUTH_PASSWORD.equals(entity.getAuthType())) {
            if (payload.password() == null || payload.password().isEmpty()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Stored SSH password is empty");
            }
            return new DecryptedSshSecret(entity.getId(), entity.getName(), AUTH_PASSWORD, payload.password(), null);
        }
        SshKeyParser.ParsedKeyInfo parsed = keyParser.parsePrivateKey(payload.privateKey(), payload.passphrase());
        return new DecryptedSshSecret(entity.getId(), entity.getName(), AUTH_PRIVATE_KEY, null, parsed.keyPair());
    }

    private void applySecretPayload(SshCredentialEntity target, String authType, SaveRequest req, boolean secretRequired) {
        if (AUTH_PASSWORD.equals(authType)) {
            boolean hasNewPassword = req.password() != null && !req.password().isEmpty();
            if (!hasNewPassword && secretRequired) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Password is required for password credential");
            }
            if (hasNewPassword) {
                target.setSecretEnc(encryptSecret(target.getId(), new SshSecretPayload(req.password(), null, null)));
            }
            target.setPublicKey(null);
            target.setKeyAlgorithm(null);
            target.setFingerprint(null);
            return;
        }

        boolean hasNewKey = req.privateKey() != null && !req.privateKey().isBlank();
        if (!hasNewKey && secretRequired) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Private key is required for private_key credential");
        }
        if (hasNewKey) {
            SshKeyParser.ParsedKeyInfo parsed = keyParser.parsePrivateKey(req.privateKey(), req.passphrase());
            target.setPublicKey(parsed.publicKey());
            target.setKeyAlgorithm(parsed.keyAlgorithm());
            target.setFingerprint(parsed.fingerprint());
            target.setSecretEnc(encryptSecret(
                    target.getId(),
                    new SshSecretPayload(null, req.privateKey().replace("\r\n", "\n").trim() + "\n", trimToNull(req.passphrase()))
            ));
        }
    }

    private void ensureUniqueName(String name, String excludeId) {
        LambdaQueryWrapper<SshCredentialEntity> q = new LambdaQueryWrapper<SshCredentialEntity>()
                .eq(SshCredentialEntity::getName, name);
        if (excludeId != null) {
            q.ne(SshCredentialEntity::getId, excludeId);
        }
        if (credentialMapper.selectCount(q) > 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "SSH credential name already exists: " + name);
        }
    }

    private String normalizeAuthType(String raw) {
        if (raw == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "authType is required");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if (!AUTH_PASSWORD.equals(norm) && !AUTH_PRIVATE_KEY.equals(norm)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Unsupported SSH authType: " + raw);
        }
        return norm;
    }

    private byte[] encryptSecret(String id, SshSecretPayload payload) {
        try {
            return vaultService.encryptString("ssh_credentials:" + id + ":secret", objectMapper.writeValueAsString(payload));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize SSH secret payload", e);
        }
    }

    private SshSecretPayload decryptSecret(SshCredentialEntity entity) {
        String json = vaultService.decryptString("ssh_credentials:" + entity.getId() + ":secret", entity.getSecretEnc());
        try {
            return objectMapper.readValue(json, SshSecretPayload.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to deserialize SSH secret payload", e);
        }
    }

    private SshCredentialView toView(SshCredentialEntity entity) {
        return new SshCredentialView(
                entity.getId(),
                entity.getName(),
                entity.getAuthType(),
                entity.getDefaultUsername(),
                entity.getPublicKey(),
                entity.getKeyAlgorithm(),
                entity.getFingerprint(),
                entity.getDescription(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    public record SaveRequest(
            String name,
            String authType,
            String defaultUsername,
            String password,
            String privateKey,
            String passphrase,
            String description
    ) {
    }

    public record GenerateRequest(
            String name,
            String defaultUsername,
            String comment,
            String description
    ) {
    }

    public record SshCredentialView(
            String id,
            String name,
            String authType,
            String defaultUsername,
            String publicKey,
            String keyAlgorithm,
            String fingerprint,
            String description,
            long createdAt,
            long updatedAt
    ) {
    }

    public record SshSecretPayload(
            String password,
            String privateKey,
            String passphrase
    ) {
    }

    public record DecryptedSshSecret(
            String id,
            String name,
            String authType,
            String password,
            KeyPair keyPair
    ) {
    }
}
