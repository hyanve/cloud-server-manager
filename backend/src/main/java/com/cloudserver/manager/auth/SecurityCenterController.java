package com.cloudserver.manager.auth;

import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.auth.entity.UserEntity;
import com.cloudserver.manager.auth.entity.UserPasskeyEntity;
import com.cloudserver.manager.auth.entity.UserSessionEntity;
import com.cloudserver.manager.auth.mapper.UserMapper;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.network.GeoIpService;
import com.cloudserver.manager.vault.VaultService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/api/v1/security")
public class SecurityCenterController {

    private final UserMapper userMapper;
    private final PasskeyService passkeyService;
    private final TotpService totpService;
    private final SessionService sessionService;
    private final VaultService vaultService;
    private final AuditService auditService;
    private final GeoIpService geoIpService;
    private final CsmProperties properties;

    private final Map<String, PendingTotpSetup> pendingTotpSetups = new ConcurrentHashMap<>();

    public SecurityCenterController(
            UserMapper userMapper,
            PasskeyService passkeyService,
            TotpService totpService,
            SessionService sessionService,
            VaultService vaultService,
            AuditService auditService,
            GeoIpService geoIpService,
            CsmProperties properties
    ) {
        this.userMapper = userMapper;
        this.passkeyService = passkeyService;
        this.totpService = totpService;
        this.sessionService = sessionService;
        this.vaultService = vaultService;
        this.auditService = auditService;
        this.geoIpService = geoIpService;
        this.properties = properties;
    }

    @GetMapping("/overview")
    public ApiResponse<SecurityOverviewResponse> getOverview(@AuthenticationPrincipal AuthenticatedUser authUser) {
        UserEntity user = requireUser(authUser.userId());
        long passkeyCount = passkeyService.countByUserId(user.getId());
        int remainingRecovery = totpService.countRemainingRecoveryCodes(user.getRecoveryCodesJson());
        return ApiResponse.ok(new SecurityOverviewResponse(
                user.getUsername(),
                Boolean.TRUE.equals(user.getTotpEnabled()),
                passkeyCount,
                remainingRecovery,
                vaultService.isUnsealed()
        ));
    }

    @GetMapping("/passkeys")
    public ApiResponse<List<PasskeyItem>> listPasskeys(@AuthenticationPrincipal AuthenticatedUser authUser) {
        List<PasskeyItem> items = passkeyService.listByUserId(authUser.userId()).stream()
                .map(pk -> new PasskeyItem(pk.getId(), pk.getLabel(), pk.getCreatedAt(), pk.getLastUsedAt()))
                .toList();
        return ApiResponse.ok(items);
    }

    @PostMapping("/passkeys/register-options")
    public ApiResponse<Map<String, Object>> passkeyRegisterOptions(@AuthenticationPrincipal AuthenticatedUser authUser) {
        UserEntity user = requireUser(authUser.userId());
        List<UserPasskeyEntity> existing = passkeyService.listByUserId(user.getId());
        return ApiResponse.ok(passkeyService.createRegistrationOptions("sec:" + user.getId(), user, existing));
    }

    @PostMapping("/passkeys/register")
    public ApiResponse<PasskeyItem> registerPasskey(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody RegisterPasskeyRequest request,
            @RequestHeader(value = "Origin", required = false) String origin,
            HttpServletRequest httpRequest
    ) {
        UserEntity user = requireUser(authUser.userId());
        UserPasskeyEntity saved = passkeyService.verifyAndSaveRegistration(
                "sec:" + user.getId(),
                user,
                request.label(),
                request.credentialJson(),
                origin
        );
        auditService.record(
                user.getId(),
                "security.passkey.added",
                "passkey",
                saved.getId(),
                ClientIpResolver.resolve(httpRequest),
                Map.of("label", saved.getLabel())
        );
        return ApiResponse.ok(new PasskeyItem(saved.getId(), saved.getLabel(), saved.getCreatedAt(), saved.getLastUsedAt()));
    }

    @PatchMapping("/passkeys/{id}")
    public ApiResponse<PasskeyItem> renamePasskey(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody RenamePasskeyRequest request,
            HttpServletRequest httpRequest
    ) {
        UserPasskeyEntity updated = passkeyService.renamePasskey(authUser.userId(), id, request.label());
        auditService.record(
                authUser.userId(),
                "security.passkey.renamed",
                "passkey",
                updated.getId(),
                ClientIpResolver.resolve(httpRequest),
                Map.of("label", updated.getLabel())
        );
        return ApiResponse.ok(new PasskeyItem(updated.getId(), updated.getLabel(), updated.getCreatedAt(), updated.getLastUsedAt()));
    }

    @DeleteMapping("/passkeys/{id}")
    public ApiResponse<Void> deletePasskey(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            HttpServletRequest httpRequest
    ) {
        UserEntity user = requireUser(authUser.userId());
        UserPasskeyEntity removed = passkeyService.deletePasskey(user, id);
        auditService.record(
                user.getId(),
                "security.passkey.removed",
                "passkey",
                removed.getId(),
                ClientIpResolver.resolve(httpRequest),
                Map.of("label", removed.getLabel())
        );
        return ApiResponse.ok();
    }

    @PostMapping("/totp/setup-options")
    public ApiResponse<TotpSetupResponse> totpSetupOptions(@AuthenticationPrincipal AuthenticatedUser authUser) {
        UserEntity user = requireUser(authUser.userId());
        String secret = totpService.generateBase32Secret();
        String uri = totpService.buildOtpAuthUri(properties.getAuth().getRpName(), user.getUsername(), secret);
        pendingTotpSetups.put(user.getId(), new PendingTotpSetup(secret, System.currentTimeMillis() + 600_000L));
        return ApiResponse.ok(new TotpSetupResponse(secret, uri));
    }

    @PostMapping("/totp/enable")
    public ApiResponse<Void> enableTotp(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody EnableTotpRequest request,
            HttpServletRequest httpRequest
    ) {
        UserEntity user = requireUser(authUser.userId());
        verifyUserPassword(user, request.currentPassword());

        PendingTotpSetup pending = pendingTotpSetups.get(user.getId());
        if (pending == null || pending.expiresAt() < System.currentTimeMillis()) {
            throw new BizException(ErrorCode.PRE_AUTH_EXPIRED, "TOTP setup expired, please regenerate QR code");
        }
        Long matchedWindow = totpService.verifyCode(pending.secret(), request.code(), null);
        if (matchedWindow == null) {
            throw new BizException(ErrorCode.INVALID_2FA, "Invalid 6-digit TOTP code");
        }

        byte[] enc = vaultService.encryptString("users:" + user.getId() + ":totp_secret", pending.secret());
        UserEntity update = new UserEntity();
        update.setId(user.getId());
        update.setTotpSecretEnc(enc);
        update.setTotpEnabled(true);
        update.setLastTotpWindow(matchedWindow);
        update.setUpdatedAt(System.currentTimeMillis());
        userMapper.updateById(update);
        pendingTotpSetups.remove(user.getId());

        auditService.record(user.getId(), "security.totp.enabled", "user", user.getId(), ClientIpResolver.resolve(httpRequest), Map.of());
        return ApiResponse.ok();
    }

    @PostMapping("/totp/disable")
    public ApiResponse<Void> disableTotp(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody PasswordConfirmRequest request,
            HttpServletRequest httpRequest
    ) {
        UserEntity user = requireUser(authUser.userId());
        verifyUserPassword(user, request.currentPassword());

        long passkeyCount = passkeyService.countByUserId(user.getId());
        if (passkeyCount == 0) {
            throw new BizException(ErrorCode.LAST_2FA_FACTOR, "Cannot disable TOTP when no Passkeys are registered");
        }

        userMapper.update(
                null,
                new LambdaUpdateWrapper<UserEntity>()
                        .eq(UserEntity::getId, user.getId())
                        .set(UserEntity::getTotpEnabled, false)
                        .set(UserEntity::getTotpSecretEnc, null)
                        .set(UserEntity::getLastTotpWindow, null)
                        .set(UserEntity::getUpdatedAt, System.currentTimeMillis())
        );

        auditService.record(user.getId(), "security.totp.disabled", "user", user.getId(), ClientIpResolver.resolve(httpRequest), Map.of());
        return ApiResponse.ok();
    }

    @PostMapping("/recovery-codes/regenerate")
    public ApiResponse<RecoveryCodesResponse> regenerateRecoveryCodes(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody PasswordConfirmRequest request,
            HttpServletRequest httpRequest
    ) {
        UserEntity user = requireUser(authUser.userId());
        verifyUserPassword(user, request.currentPassword());

        List<String> codes = totpService.generateRecoveryCodes(8);
        UserEntity update = new UserEntity();
        update.setId(user.getId());
        update.setRecoveryCodesJson(totpService.hashRecoveryCodes(codes));
        update.setUpdatedAt(System.currentTimeMillis());
        userMapper.updateById(update);

        auditService.record(user.getId(), "security.recovery_codes.regenerated", "user", user.getId(), ClientIpResolver.resolve(httpRequest), Map.of());
        return ApiResponse.ok(new RecoveryCodesResponse(codes));
    }

    @PostMapping("/password/passkey-options")
    public ApiResponse<Map<String, Object>> passwordChangePasskeyOptions(
            @AuthenticationPrincipal AuthenticatedUser authUser
    ) {
        List<UserPasskeyEntity> passkeys = passkeyService.listByUserId(authUser.userId());
        if (passkeys.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "No passkeys registered");
        }
        return ApiResponse.ok(passkeyService.createAssertionOptions(
                "pwd:" + authUser.userId() + ":" + authUser.sessionId(),
                passkeys
        ));
    }

    @PostMapping("/password")
    public ApiResponse<Void> changePassword(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody ChangePasswordRequest request,
            @RequestHeader(value = "Origin", required = false) String origin,
            HttpServletRequest httpRequest
    ) {
        UserEntity user = requireUser(authUser.userId());
        boolean hasPasskey = request.passkeyCredentialJson() != null && !request.passkeyCredentialJson().isBlank();
        boolean hasTotp = request.totpCode() != null && !request.totpCode().isBlank();
        if (!hasPasskey && !hasTotp) {
            throw new BizException(ErrorCode.INVALID_2FA, "2FA verification (TOTP or Passkey) is required");
        }

        byte[] dek = vaultService.verifyAndUnwrapDek(request.currentPassword().toCharArray(), user.getPasswordVerifier());
        try {
            String method;
            Long matchedTotpWindow = null;
            if (hasPasskey) {
                List<UserPasskeyEntity> passkeys = passkeyService.listByUserId(user.getId());
                if (passkeys.isEmpty()) {
                    throw new BizException(ErrorCode.INVALID_2FA, "No passkeys registered");
                }
                UserPasskeyEntity used = passkeyService.verifyAssertion(
                        "pwd:" + user.getId() + ":" + authUser.sessionId(),
                        passkeys,
                        request.passkeyCredentialJson(),
                        origin
                );
                method = "passkey:" + used.getLabel();
            } else {
                if (!Boolean.TRUE.equals(user.getTotpEnabled()) || user.getTotpSecretEnc() == null) {
                    throw new BizException(ErrorCode.INVALID_2FA, "TOTP is not enabled");
                }
                String totpSecret = vaultService.decryptStringWithKey(
                        dek,
                        "users:" + user.getId() + ":totp_secret",
                        user.getTotpSecretEnc()
                );
                matchedTotpWindow = totpService.verifyCode(totpSecret, request.totpCode(), user.getLastTotpWindow());
                if (matchedTotpWindow == null) {
                    throw new BizException(ErrorCode.INVALID_2FA, "Invalid 6-digit TOTP code");
                }
                method = "totp";
            }

            String newVerifier = vaultService.rotateMasterPasswordWithDek(dek, request.newPassword().toCharArray());

            UserEntity update = new UserEntity();
            update.setId(user.getId());
            update.setPasswordVerifier(newVerifier);
            if (matchedTotpWindow != null) {
                update.setLastTotpWindow(matchedTotpWindow);
            }
            update.setUpdatedAt(System.currentTimeMillis());
            userMapper.updateById(update);

            sessionService.revokeOtherSessions(user.getId(), authUser.sessionId());
            auditService.record(
                    user.getId(),
                    "security.password.changed",
                    "user",
                    user.getId(),
                    ClientIpResolver.resolve(httpRequest),
                    Map.of("method", method)
            );
            return ApiResponse.ok();
        } finally {
            java.util.Arrays.fill(dek, (byte) 0);
        }
    }

    @GetMapping("/sessions")
    public ApiResponse<List<SessionItem>> listSessions(@AuthenticationPrincipal AuthenticatedUser authUser) {
        List<UserSessionEntity> sessions = sessionService.listActiveSessions(authUser.userId());
        List<SessionItem> result = sessions.stream()
                .map(s -> new SessionItem(
                        s.getId(),
                        s.getClientType(),
                        s.getDeviceName(),
                        s.getIpAddress(),
                        s.getCountryCode() != null ? s.getCountryCode() : geoIpService.lookupCountryCode(s.getIpAddress()),
                        s.getLastActiveAt(),
                        s.getCreatedAt(),
                        s.getExpiresAt(),
                        s.getId().equals(authUser.sessionId())
                ))
                .toList();
        return ApiResponse.ok(result);
    }

    @DeleteMapping("/sessions/{id}")
    public ApiResponse<Void> revokeSession(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            HttpServletRequest httpRequest
    ) {
        boolean deleted = sessionService.revokeSession(authUser.userId(), id);
        if (!deleted) {
            throw new BizException(ErrorCode.NOT_FOUND, "Session not found");
        }
        auditService.record(authUser.userId(), "security.session.revoked", "session", id, ClientIpResolver.resolve(httpRequest), Map.of());
        return ApiResponse.ok();
    }

    @PostMapping("/sessions/batch-revoke")
    public ApiResponse<BatchRevokeSessionsResponse> batchRevokeSessions(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody BatchRevokeSessionsRequest request,
            HttpServletRequest httpRequest
    ) {
        List<String> targetIds = request.sessionIds().stream()
                .filter(id -> id != null && !id.isBlank())
                .map(String::trim)
                .filter(id -> !id.equals(authUser.sessionId()))
                .distinct()
                .toList();
        int revokedCount = sessionService.revokeSessions(authUser.userId(), targetIds, authUser.sessionId());
        if (revokedCount > 0) {
            auditService.record(
                    authUser.userId(),
                    "security.session.batch_revoked",
                    "session",
                    null,
                    ClientIpResolver.resolve(httpRequest),
                    Map.of("count", revokedCount, "sessionIds", targetIds)
            );
        }
        return ApiResponse.ok(new BatchRevokeSessionsResponse(revokedCount));
    }

    @PostMapping("/sessions/revoke-others")
    public ApiResponse<BatchRevokeSessionsResponse> revokeOtherSessions(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            HttpServletRequest httpRequest
    ) {
        int revokedCount = sessionService.revokeOtherSessions(authUser.userId(), authUser.sessionId());
        if (revokedCount > 0) {
            auditService.record(
                    authUser.userId(),
                    "security.session.revoked_others",
                    "session",
                    null,
                    ClientIpResolver.resolve(httpRequest),
                    Map.of("count", revokedCount)
            );
        }
        return ApiResponse.ok(new BatchRevokeSessionsResponse(revokedCount));
    }

    private UserEntity requireUser(String userId) {
        UserEntity user = userMapper.selectById(userId);
        if (user == null) {
            throw new BizException(ErrorCode.UNAUTHORIZED);
        }
        return user;
    }

    private void verifyUserPassword(UserEntity user, String password) {
        byte[] dek = vaultService.verifyAndUnwrapDek(password.toCharArray(), user.getPasswordVerifier());
        java.util.Arrays.fill(dek, (byte) 0);
    }

    private record PendingTotpSetup(String secret, long expiresAt) {
    }

    public record SecurityOverviewResponse(
            String username,
            boolean totpEnabled,
            long passkeyCount,
            int remainingRecoveryCodes,
            boolean vaultUnsealed
    ) {
    }

    public record PasskeyItem(String id, String label, long createdAt, Long lastUsedAt) {
    }

    public record RegisterPasskeyRequest(@Size(max = 64) String label, @NotBlank String credentialJson) {
    }

    public record RenamePasskeyRequest(@NotBlank @Size(max = 64) String label) {
    }

    public record TotpSetupResponse(String secret, String otpAuthUri) {
    }

    public record EnableTotpRequest(@NotBlank String currentPassword, @NotBlank String code) {
    }

    public record PasswordConfirmRequest(@NotBlank String currentPassword) {
    }

    public record RecoveryCodesResponse(List<String> recoveryCodes) {
    }

    public record ChangePasswordRequest(
            @NotBlank String currentPassword,
            @NotBlank @Size(min = 10, max = 128, message = "New password must be at least 10 characters") String newPassword,
            String totpCode,
            String passkeyCredentialJson
    ) {
    }

    public record SessionItem(
            String id,
            String clientType,
            String deviceName,
            String ipAddress,
            String countryCode,
            long lastActiveAt,
            long createdAt,
            long expiresAt,
            boolean current
    ) {
    }

    public record BatchRevokeSessionsRequest(@NotEmpty List<@NotBlank String> sessionIds) {
    }

    public record BatchRevokeSessionsResponse(int revokedCount) {
    }
}
