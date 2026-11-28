package com.cloudserver.manager.setup;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.auth.PasskeyService;
import com.cloudserver.manager.auth.SessionService;
import com.cloudserver.manager.auth.TotpService;
import com.cloudserver.manager.auth.entity.UserEntity;
import com.cloudserver.manager.auth.entity.UserPasskeyEntity;
import com.cloudserver.manager.auth.mapper.UserMapper;
import com.cloudserver.manager.auth.mapper.UserPasskeyMapper;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.vault.VaultService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class SetupService {

    private final UserMapper userMapper;
    private final UserPasskeyMapper passkeyMapper;
    private final VaultService vaultService;
    private final TotpService totpService;
    private final PasskeyService passkeyService;
    private final SessionService sessionService;
    private final AuditService auditService;
    private final CsmProperties properties;
    private final SecureRandom secureRandom = new SecureRandom();

    private volatile PendingSetup activeSetup;

    public SetupService(
            UserMapper userMapper,
            UserPasskeyMapper passkeyMapper,
            VaultService vaultService,
            TotpService totpService,
            PasskeyService passkeyService,
            SessionService sessionService,
            AuditService auditService,
            CsmProperties properties
    ) {
        this.userMapper = userMapper;
        this.passkeyMapper = passkeyMapper;
        this.vaultService = vaultService;
        this.totpService = totpService;
        this.passkeyService = passkeyService;
        this.sessionService = sessionService;
        this.auditService = auditService;
        this.properties = properties;
    }

    public boolean isSetupCompleted() {
        Long count = userMapper.selectCount(
                new LambdaQueryWrapper<UserEntity>()
                        .eq(UserEntity::getSetupCompleted, true)
        );
        return count != null && count > 0;
    }

    @Transactional
    public InitAdminResult initAdmin(String username, String password, String clientIp) {
        ensureNotInitialized();

        String cleanUsername = username.trim();
        String verifier = vaultService.initializeVault(password.toCharArray());

        // Clear any leftover incomplete setup rows
        passkeyMapper.delete(null);
        userMapper.delete(null);

        long now = System.currentTimeMillis();
        UserEntity user = new UserEntity();
        user.setId(UUID.randomUUID().toString());
        user.setUsername(cleanUsername);
        user.setPasswordVerifier(verifier);
        user.setTotpEnabled(false);
        user.setSetupCompleted(false);
        user.setCreatedAt(now);
        user.setUpdatedAt(now);
        userMapper.insert(user);

        String setupToken = generateSetupToken();
        String totpSecret = totpService.generateBase32Secret();
        String otpAuthUri = totpService.buildOtpAuthUri(properties.getAuth().getRpName(), cleanUsername, totpSecret);

        this.activeSetup = new PendingSetup(setupToken, user.getId(), totpSecret, now + 1800_000L);
        auditService.record(user.getId(), "setup.admin_created", "user", user.getId(), clientIp, Map.of("username", cleanUsername));

        return new InitAdminResult(setupToken, totpSecret, otpAuthUri);
    }

    public void bindTotp(String setupToken, String code, String clientIp) {
        PendingSetup pending = requireActiveSetup(setupToken);
        UserEntity user = requireSetupUser(pending.userId());

        Long matchedWindow = totpService.verifyCode(pending.pendingTotpSecret(), code, null);
        if (matchedWindow == null) {
            throw new BizException(ErrorCode.INVALID_2FA, "Invalid 6-digit TOTP code");
        }

        byte[] encryptedSecret = vaultService.encryptString(
                "users:" + user.getId() + ":totp_secret",
                pending.pendingTotpSecret()
        );

        UserEntity update = new UserEntity();
        update.setId(user.getId());
        update.setTotpSecretEnc(encryptedSecret);
        update.setTotpEnabled(true);
        update.setLastTotpWindow(matchedWindow);
        update.setUpdatedAt(System.currentTimeMillis());
        userMapper.updateById(update);

        auditService.record(user.getId(), "setup.totp_bound", "user", user.getId(), clientIp, Map.of());
    }

    public Map<String, Object> createPasskeyRegistrationOptions(String setupToken) {
        PendingSetup pending = requireActiveSetup(setupToken);
        UserEntity user = requireSetupUser(pending.userId());
        List<UserPasskeyEntity> existing = passkeyService.listByUserId(user.getId());
        return passkeyService.createRegistrationOptions("setup:" + user.getId(), user, existing);
    }

    public UserPasskeyEntity registerPasskey(
            String setupToken,
            String label,
            String credentialJson,
            String originHeader,
            String clientIp
    ) {
        PendingSetup pending = requireActiveSetup(setupToken);
        UserEntity user = requireSetupUser(pending.userId());
        UserPasskeyEntity passkey = passkeyService.verifyAndSaveRegistration(
                "setup:" + user.getId(),
                user,
                label,
                credentialJson,
                originHeader
        );
        auditService.record(user.getId(), "setup.passkey_bound", "passkey", passkey.getId(), clientIp, Map.of("label", passkey.getLabel()));
        return passkey;
    }

    @Transactional
    public CompleteSetupResult completeSetup(String setupToken, String clientType, String deviceName, String clientIp) {
        PendingSetup pending = requireActiveSetup(setupToken);
        UserEntity user = requireSetupUser(pending.userId());

        long passkeyCount = passkeyService.countByUserId(user.getId());
        boolean hasTotp = Boolean.TRUE.equals(user.getTotpEnabled());
        if (!hasTotp && passkeyCount == 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Please bind at least one Passkey or TOTP authenticator before completing setup");
        }

        List<String> recoveryCodes = totpService.generateRecoveryCodes(8);
        String hashedRecoveryJson = totpService.hashRecoveryCodes(recoveryCodes);

        UserEntity update = new UserEntity();
        update.setId(user.getId());
        update.setRecoveryCodesJson(hashedRecoveryJson);
        update.setSetupCompleted(true);
        update.setUpdatedAt(System.currentTimeMillis());
        userMapper.updateById(update);

        this.activeSetup = null;
        SessionService.CreatedSession session = sessionService.createSession(user.getId(), clientType, deviceName, clientIp);
        auditService.record(
                user.getId(),
                "setup.completed",
                "user",
                user.getId(),
                clientIp,
                Map.of("totpEnabled", hasTotp, "passkeyCount", passkeyCount)
        );

        return new CompleteSetupResult(
                session.rawToken(),
                session.expiresAt(),
                recoveryCodes,
                user.getId(),
                user.getUsername()
        );
    }

    private void ensureNotInitialized() {
        if (isSetupCompleted()) {
            throw new BizException(ErrorCode.ALREADY_INITIALIZED);
        }
    }

    private PendingSetup requireActiveSetup(String setupToken) {
        ensureNotInitialized();
        PendingSetup current = this.activeSetup;
        if (current == null || setupToken == null || !current.setupToken().equals(setupToken)
                || current.expiresAt() < System.currentTimeMillis()) {
            throw new BizException(ErrorCode.PRE_AUTH_EXPIRED, "Setup session expired, please restart step 1");
        }
        return current;
    }

    private UserEntity requireSetupUser(String userId) {
        UserEntity user = userMapper.selectById(userId);
        if (user == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Setup user not found");
        }
        return user;
    }

    private String generateSetupToken() {
        byte[] bytes = new byte[24];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private record PendingSetup(String setupToken, String userId, String pendingTotpSecret, long expiresAt) {
    }

    public record InitAdminResult(String setupToken, String totpSecret, String otpAuthUri) {
    }

    public record CompleteSetupResult(
            String accessToken,
            long expiresAt,
            List<String> recoveryCodes,
            String userId,
            String username
    ) {
    }
}
