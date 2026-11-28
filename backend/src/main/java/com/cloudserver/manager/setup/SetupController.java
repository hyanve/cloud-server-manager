package com.cloudserver.manager.setup;

import com.cloudserver.manager.auth.entity.UserPasskeyEntity;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ClientIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/setup")
public class SetupController {

    private final SetupService setupService;

    public SetupController(SetupService setupService) {
        this.setupService = setupService;
    }

    @PostMapping("/init-admin")
    public ApiResponse<InitAdminResponse> initAdmin(
            @Valid @RequestBody InitAdminRequest request,
            HttpServletRequest httpRequest
    ) {
        SetupService.InitAdminResult result = setupService.initAdmin(
                request.username(),
                request.password(),
                ClientIpResolver.resolve(httpRequest)
        );
        return ApiResponse.ok(new InitAdminResponse(
                result.setupToken(),
                new TotpSetupInfo(result.totpSecret(), result.otpAuthUri())
        ));
    }

    @PostMapping("/bind-totp")
    public ApiResponse<Void> bindTotp(
            @Valid @RequestBody BindTotpRequest request,
            HttpServletRequest httpRequest
    ) {
        setupService.bindTotp(request.setupToken(), request.code(), ClientIpResolver.resolve(httpRequest));
        return ApiResponse.ok();
    }

    @PostMapping("/passkey/register-options")
    public ApiResponse<Map<String, Object>> passkeyOptions(@Valid @RequestBody SetupTokenRequest request) {
        return ApiResponse.ok(setupService.createPasskeyRegistrationOptions(request.setupToken()));
    }

    @PostMapping("/passkey/register")
    public ApiResponse<PasskeySummary> registerPasskey(
            @Valid @RequestBody RegisterPasskeyRequest request,
            @RequestHeader(value = "Origin", required = false) String origin,
            HttpServletRequest httpRequest
    ) {
        UserPasskeyEntity saved = setupService.registerPasskey(
                request.setupToken(),
                request.label(),
                request.credentialJson(),
                origin,
                ClientIpResolver.resolve(httpRequest)
        );
        return ApiResponse.ok(new PasskeySummary(saved.getId(), saved.getLabel(), saved.getCreatedAt()));
    }

    @PostMapping("/complete")
    public ApiResponse<CompleteSetupResponse> complete(
            @Valid @RequestBody CompleteSetupRequest request,
            HttpServletRequest httpRequest
    ) {
        SetupService.CompleteSetupResult result = setupService.completeSetup(
                request.setupToken(),
                request.clientType(),
                request.deviceName(),
                ClientIpResolver.resolve(httpRequest)
        );
        return ApiResponse.ok(new CompleteSetupResponse(
                result.accessToken(),
                result.expiresAt(),
                result.recoveryCodes(),
                new UserDto(result.userId(), result.username())
        ));
    }

    public record InitAdminRequest(
            @NotBlank(message = "Username is required")
            @Size(min = 3, max = 32, message = "Username must be 3-32 characters")
            @Pattern(regexp = "^[a-zA-Z0-9_.-]+$", message = "Username may only contain letters, digits, _, ., -")
            String username,

            @NotBlank(message = "Master password is required")
            @Size(min = 10, max = 128, message = "Master password must be at least 10 characters")
            String password
    ) {
    }

    public record TotpSetupInfo(String secret, String otpAuthUri) {
    }

    public record InitAdminResponse(String setupToken, TotpSetupInfo totpSetup) {
    }

    public record BindTotpRequest(
            @NotBlank String setupToken,
            @NotBlank String code
    ) {
    }

    public record SetupTokenRequest(@NotBlank String setupToken) {
    }

    public record RegisterPasskeyRequest(
            @NotBlank String setupToken,
            @Size(max = 64) String label,
            @NotBlank String credentialJson
    ) {
    }

    public record PasskeySummary(String id, String label, long createdAt) {
    }

    public record CompleteSetupRequest(
            @NotBlank String setupToken,
            String clientType,
            String deviceName
    ) {
    }

    public record UserDto(String id, String username) {
    }

    public record CompleteSetupResponse(
            String accessToken,
            long expiresAt,
            List<String> recoveryCodes,
            UserDto user
    ) {
    }
}
