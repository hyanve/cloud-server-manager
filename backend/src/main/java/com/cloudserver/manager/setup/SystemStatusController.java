package com.cloudserver.manager.setup;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.vault.VaultService;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/system")
public class SystemStatusController {

    private final SetupService setupService;
    private final VaultService vaultService;

    public SystemStatusController(SetupService setupService, VaultService vaultService) {
        this.setupService = setupService;
        this.vaultService = vaultService;
    }

    @GetMapping("/status")
    public ApiResponse<SystemStatusResponse> getStatus() {
        boolean initialized = setupService.isSetupCompleted();
        boolean vaultSealed = !vaultService.isUnsealed();

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        UserSummary userSummary = null;
        boolean authenticated = false;
        if (auth != null && auth.getPrincipal() instanceof AuthenticatedUser user) {
            authenticated = true;
            userSummary = new UserSummary(user.userId(), user.username());
        }

        return ApiResponse.ok(new SystemStatusResponse(initialized, vaultSealed, authenticated, userSummary));
    }

    public record SystemStatusResponse(
            boolean initialized,
            boolean vaultSealed,
            boolean authenticated,
            UserSummary user
    ) {
    }

    public record UserSummary(String id, String username) {
    }
}
