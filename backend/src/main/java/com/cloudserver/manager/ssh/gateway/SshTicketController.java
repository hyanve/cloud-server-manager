package com.cloudserver.manager.ssh.gateway;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.vault.VaultService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/ssh")
public class SshTicketController {

    private final SshClientManager sshClientManager;
    private final SshWsTicketStore ticketStore;
    private final VaultService vaultService;

    public SshTicketController(
            SshClientManager sshClientManager,
            SshWsTicketStore ticketStore,
            VaultService vaultService
    ) {
        this.sshClientManager = sshClientManager;
        this.ticketStore = ticketStore;
        this.vaultService = vaultService;
    }

    @PostMapping("/tickets")
    public ApiResponse<TicketResponse> createTicket(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody CreateTicketRequest body,
            HttpServletRequest request
    ) {
        if (!vaultService.isUnsealed()) {
            throw new BizException(ErrorCode.VAULT_SEALED);
        }

        SshClientManager.SshConnectSpec spec = sshClientManager.resolveConnectSpec(
                body.serverId(),
                body.host(),
                body.port(),
                body.username(),
                body.credentialId(),
                body.proxyId() != null ? body.proxyId() : null,
                false
        );

        int cols = clamp(body.cols() != null ? body.cols() : 120, 20, 500);
        int rows = clamp(body.rows() != null ? body.rows() : 32, 5, 200);

        String proxyId = spec.proxy() != null ? spec.proxy().id() : null;
        SshWsTicketStore.IssuedTicket issued = ticketStore.issue(
                authUser.userId(),
                ClientIpResolver.resolve(request),
                spec.serverId(),
                spec.host(),
                spec.port(),
                spec.username(),
                spec.secret().id(),
                proxyId,
                cols,
                rows
        );
        return ApiResponse.ok(new TicketResponse(issued.ticket(), "/ws/ssh", issued.expiresAt()));
    }

    private static int clamp(int val, int min, int max) {
        return Math.max(min, Math.min(max, val));
    }

    public record CreateTicketRequest(
            @NotBlank String serverId,
            String host,
            Integer port,
            String username,
            String credentialId,
            String proxyId,
            Integer cols,
            Integer rows
    ) {
    }

    public record TicketResponse(String ticket, String wsPath, long expiresAt) {
    }
}
