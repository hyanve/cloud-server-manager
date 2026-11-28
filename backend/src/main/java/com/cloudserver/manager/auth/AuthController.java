package com.cloudserver.manager.auth;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.auth.entity.UserEntity;
import com.cloudserver.manager.auth.entity.UserPasskeyEntity;
import com.cloudserver.manager.auth.mapper.UserMapper;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.ssh.gateway.SshSessionRegistry;
import com.cloudserver.manager.vault.VaultService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final UserMapper userMapper;
    private final VaultService vaultService;
    private final PreAuthSessionStore preAuthSessionStore;
    private final TotpService totpService;
    private final PasskeyService passkeyService;
    private final SessionService sessionService;
    private final AuditService auditService;
    private final SshSessionRegistry sshSessionRegistry;

    public AuthController(
            UserMapper userMapper,
            VaultService vaultService,
            PreAuthSessionStore preAuthSessionStore,
            TotpService totpService,
            PasskeyService passkeyService,
            SessionService sessionService,
            AuditService auditService,
            SshSessionRegistry sshSessionRegistry
    ) {
        this.userMapper = userMapper;
        this.vaultService = vaultService;
        this.preAuthSessionStore = preAuthSessionStore;
        this.totpService = totpService;
        this.passkeyService = passkeyService;
        this.sessionService = sessionService;
        this.auditService = auditService;
        this.sshSessionRegistry = sshSessionRegistry;
    }

    @PostMapping("/login/step1")
    public ApiResponse<LoginStep1Response> loginStep1(
            @Valid @RequestBody LoginStep1Request request,
            HttpServletRequest httpRequest
    ) {
        String clientIp = ClientIpResolver.resolve(httpRequest);
        String username = request.username().trim();
        preAuthSessionStore.checkRateLimit(clientIp, username);

        UserEntity user = userMapper.selectOne(
                new LambdaQueryWrapper<UserEntity>()
                        .eq(UserEntity::getUsername, username)
                        .eq(UserEntity::getSetupCompleted, true)
        );
        if (user == null) {
            vaultService.performDummyVerification(request.password().toCharArray());
            preAuthSessionStore.recordFailure(clientIp, username);
            auditService.record(null, "auth.login.failed_step1", "user", username, clientIp, Map.of("reason", "user_not_found"));
            throw new BizException(ErrorCode.INVALID_CREDENTIALS);
        }

        byte[] candidateDek;
        try {
            candidateDek = vaultService.verifyAndUnwrapDek(request.password().toCharArray(), user.getPasswordVerifier());
        } catch (BizException ex) {
            if (ex.getErrorCode() != ErrorCode.RATE_LIMITED) {
                preAuthSessionStore.recordFailure(clientIp, username);
                auditService.record(user.getId(), "auth.login.failed_step1", "user", user.getId(), clientIp, Map.of("reason", "bad_password"));
            }
            throw ex;
        }

        try {
            String preAuthToken = preAuthSessionStore.create(user.getId(), candidateDek);
            List<UserPasskeyEntity> passkeys = passkeyService.listByUserId(user.getId());
            Map<String, Object> passkeyOptions = passkeys.isEmpty()
                    ? null
                    : passkeyService.createAssertionOptions("login:" + preAuthToken, passkeys);

            return ApiResponse.ok(new LoginStep1Response(
                    preAuthToken,
                    Boolean.TRUE.equals(user.getTotpEnabled()),
                    passkeys.size(),
                    passkeyOptions
            ));
        } finally {
            java.util.Arrays.fill(candidateDek, (byte) 0);
        }
    }

    @PostMapping("/login/step2/totp")
    public ApiResponse<LoginSuccessResponse> loginStep2Totp(
            @Valid @RequestBody LoginStep2TotpRequest request,
            HttpServletRequest httpRequest
    ) {
        String clientIp = ClientIpResolver.resolve(httpRequest);
        preAuthSessionStore.checkRateLimit(clientIp);

        PreAuthSessionStore.PreAuthContext ctx = preAuthSessionStore.getRequired(request.preAuthToken());
        UserEntity user = userMapper.selectById(ctx.userId());
        if (user == null) {
            preAuthSessionStore.remove(request.preAuthToken());
            throw new BizException(ErrorCode.PRE_AUTH_EXPIRED);
        }
        preAuthSessionStore.checkRateLimit(clientIp, user.getUsername());

        boolean verified = false;
        String method = "totp";

        if (request.code() != null && !request.code().isBlank()) {
            if (!Boolean.TRUE.equals(user.getTotpEnabled()) || user.getTotpSecretEnc() == null) {
                throw new BizException(ErrorCode.INVALID_2FA, "TOTP is not enabled");
            }
            String totpSecret = vaultService.decryptStringWithKey(
                    ctx.candidateDek(),
                    "users:" + user.getId() + ":totp_secret",
                    user.getTotpSecretEnc()
            );
            Long matchedWindow = totpService.verifyCode(totpSecret, request.code(), user.getLastTotpWindow());
            if (matchedWindow != null) {
                UserEntity update = new UserEntity();
                update.setId(user.getId());
                update.setLastTotpWindow(matchedWindow);
                update.setUpdatedAt(System.currentTimeMillis());
                userMapper.updateById(update);
                verified = true;
            }
        } else if (request.recoveryCode() != null && !request.recoveryCode().isBlank()) {
            method = "recovery_code";
            String updatedJson = totpService.consumeRecoveryCode(user.getRecoveryCodesJson(), request.recoveryCode());
            if (updatedJson != null) {
                UserEntity update = new UserEntity();
                update.setId(user.getId());
                update.setRecoveryCodesJson(updatedJson);
                update.setUpdatedAt(System.currentTimeMillis());
                userMapper.updateById(update);
                verified = true;
            }
        } else {
            throw new BizException(ErrorCode.BAD_REQUEST, "TOTP code or recovery code is required");
        }

        if (!verified) {
            preAuthSessionStore.recordFailure(clientIp, user.getUsername());
            auditService.record(user.getId(), "auth.login.failed_2fa", "user", user.getId(), clientIp, Map.of("method", method));
            boolean revoked = preAuthSessionStore.recordPreAuthFailure(request.preAuthToken());
            if (revoked) {
                throw new BizException(ErrorCode.PRE_AUTH_EXPIRED, "Too many invalid 2FA attempts, please log in again");
            }
            throw new BizException(ErrorCode.INVALID_2FA);
        }

        return ApiResponse.ok(completeStep2AndUnseal(ctx, request.preAuthToken(), user, request.clientType(), request.deviceName(), clientIp, method));
    }

    @PostMapping("/login/step2/passkey")
    public ApiResponse<LoginSuccessResponse> loginStep2Passkey(
            @Valid @RequestBody LoginStep2PasskeyRequest request,
            @RequestHeader(value = "Origin", required = false) String origin,
            HttpServletRequest httpRequest
    ) {
        String clientIp = ClientIpResolver.resolve(httpRequest);
        preAuthSessionStore.checkRateLimit(clientIp);

        PreAuthSessionStore.PreAuthContext ctx = preAuthSessionStore.getRequired(request.preAuthToken());
        UserEntity user = userMapper.selectById(ctx.userId());
        if (user == null) {
            preAuthSessionStore.remove(request.preAuthToken());
            throw new BizException(ErrorCode.PRE_AUTH_EXPIRED);
        }
        preAuthSessionStore.checkRateLimit(clientIp, user.getUsername());

        List<UserPasskeyEntity> passkeys = passkeyService.listByUserId(user.getId());
        try {
            UserPasskeyEntity used = passkeyService.verifyAssertion(
                    "login:" + request.preAuthToken(),
                    passkeys,
                    request.credentialJson(),
                    origin
            );
            return ApiResponse.ok(completeStep2AndUnseal(
                    ctx,
                    request.preAuthToken(),
                    user,
                    request.clientType(),
                    request.deviceName(),
                    clientIp,
                    "passkey:" + used.getLabel()
            ));
        } catch (BizException ex) {
            preAuthSessionStore.recordFailure(clientIp, user.getUsername());
            auditService.record(user.getId(), "auth.login.failed_2fa", "user", user.getId(), clientIp, Map.of("method", "passkey"));
            boolean revoked = preAuthSessionStore.recordPreAuthFailure(request.preAuthToken());
            if (revoked) {
                throw new BizException(ErrorCode.PRE_AUTH_EXPIRED, "Too many invalid 2FA attempts, please log in again");
            }
            throw ex;
        }
    }

    @PostMapping("/vault/lock")
    public ApiResponse<Void> lockVault(
            @AuthenticationPrincipal AuthenticatedUser user,
            HttpServletRequest httpRequest
    ) {
        vaultService.seal();
        sshSessionRegistry.closeAll("Vault locked");
        auditService.record(user.userId(), "vault.sealed", "vault", "1", ClientIpResolver.resolve(httpRequest), Map.of());
        return ApiResponse.ok();
    }

    @PostMapping("/logout")
    public ApiResponse<Void> logout(
            @AuthenticationPrincipal AuthenticatedUser user,
            HttpServletRequest httpRequest
    ) {
        sessionService.revokeSession(user.userId(), user.sessionId());
        auditService.record(user.userId(), "auth.logout", "session", user.sessionId(), ClientIpResolver.resolve(httpRequest), Map.of());
        return ApiResponse.ok();
    }

    private LoginSuccessResponse completeStep2AndUnseal(
            PreAuthSessionStore.PreAuthContext ctx,
            String preAuthToken,
            UserEntity user,
            String clientType,
            String deviceName,
            String clientIp,
            String method
    ) {
        boolean wasSealed = !vaultService.isUnsealed();
        vaultService.unseal(ctx.candidateDek());
        preAuthSessionStore.remove(preAuthToken);
        preAuthSessionStore.clearFailures(clientIp, user.getUsername());

        SessionService.CreatedSession session = sessionService.createSession(user.getId(), clientType, deviceName, clientIp);
        if (wasSealed) {
            auditService.record(user.getId(), "vault.unsealed", "vault", "1", clientIp, Map.of("method", method));
        }
        auditService.record(user.getId(), "auth.login.success", "session", session.sessionId(), clientIp, Map.of("method", method));

        return new LoginSuccessResponse(
                session.rawToken(),
                session.expiresAt(),
                new UserDto(user.getId(), user.getUsername())
        );
    }

    public record LoginStep1Request(
            @NotBlank String username,
            @NotBlank String password
    ) {
    }

    public record LoginStep1Response(
            String preAuthToken,
            boolean totpEnabled,
            int passkeyCount,
            Map<String, Object> passkeyOptions
    ) {
    }

    public record LoginStep2TotpRequest(
            @NotBlank String preAuthToken,
            String code,
            String recoveryCode,
            String clientType,
            String deviceName
    ) {
    }

    public record LoginStep2PasskeyRequest(
            @NotBlank String preAuthToken,
            @NotBlank String credentialJson,
            String clientType,
            String deviceName
    ) {
    }

    public record UserDto(String id, String username) {
    }

    public record LoginSuccessResponse(String accessToken, long expiresAt, UserDto user) {
    }
}
