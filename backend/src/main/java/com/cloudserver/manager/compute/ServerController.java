package com.cloudserver.manager.compute;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.provider.PowerAction;
import com.cloudserver.manager.ssh.gateway.SshClientManager;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/servers")
public class ServerController {

    private final CloudSyncService syncService;
    private final SshClientManager sshClientManager;

    public ServerController(CloudSyncService syncService, SshClientManager sshClientManager) {
        this.syncService = syncService;
        this.sshClientManager = sshClientManager;
    }

    @GetMapping
    public ApiResponse<List<CloudSyncService.ServerView>> listServers(
            @RequestParam(required = false) String accountId,
            @RequestParam(required = false) String providerType,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String q
    ) {
        return ApiResponse.ok(syncService.listServers(accountId, providerType, status, q));
    }

    @PostMapping("/sync-all")
    public ApiResponse<List<CloudSyncService.AccountSyncSummary>> syncAll(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(syncService.syncAllEnabled(authUser.userId(), ClientIpResolver.resolve(request)));
    }

    @PostMapping("/{id}/power")
    public ApiResponse<CloudSyncService.ServerView> powerAction(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody PowerActionBody body,
            HttpServletRequest request
    ) {
        PowerAction action = PowerAction.fromValue(body.action());
        return ApiResponse.ok(syncService.executePowerAction(
                id,
                action,
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PostMapping("/{id}/refresh")
    public ApiResponse<CloudSyncService.ServerView> refreshServer(@PathVariable String id) {
        return ApiResponse.ok(syncService.refreshServer(id));
    }

    @PutMapping("/{id}/ssh-config")
    public ApiResponse<CloudSyncService.ServerView> updateSshConfig(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @RequestBody ServerSshConfigBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(syncService.updateSshConfig(
                id,
                new CloudSyncService.ServerSshConfigRequest(
                        body.sshHostOverride(),
                        body.sshPort(),
                        body.sshUsername(),
                        body.sshCredentialId(),
                        body.sshProxyId(),
                        body.resetHostKeyFingerprint()
                ),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PostMapping("/{id}/ssh-test")
    public ApiResponse<SshClientManager.SshTestResult> testSshConnection(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @RequestBody(required = false) ServerSshTestBody body,
            HttpServletRequest request
    ) {
        SshClientManager.TestOverrideRequest override = body == null
                ? null
                : new SshClientManager.TestOverrideRequest(
                        body.sshHostOverride(),
                        body.sshPort(),
                        body.sshUsername(),
                        body.sshCredentialId(),
                        body.sshProxyId(),
                        Boolean.TRUE.equals(body.proxyOverrideProvided()),
                        body.resetHostKeyFingerprint()
                );
        return ApiResponse.ok(sshClientManager.testServerConnection(
                id,
                override,
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    public record PowerActionBody(@NotBlank String action) {
    }

    public record ServerSshConfigBody(
            String sshHostOverride,
            Integer sshPort,
            String sshUsername,
            String sshCredentialId,
            String sshProxyId,
            Boolean resetHostKeyFingerprint
    ) {
    }

    public record ServerSshTestBody(
            String sshHostOverride,
            Integer sshPort,
            String sshUsername,
            String sshCredentialId,
            String sshProxyId,
            Boolean proxyOverrideProvided,
            Boolean resetHostKeyFingerprint
    ) {
    }
}
