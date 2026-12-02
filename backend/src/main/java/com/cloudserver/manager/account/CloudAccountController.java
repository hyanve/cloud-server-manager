package com.cloudserver.manager.account;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.compute.CloudSyncService;
import com.cloudserver.manager.provider.RegionOption;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/accounts")
public class CloudAccountController {

    private final CloudAccountService accountService;
    private final CloudSyncService syncService;

    public CloudAccountController(CloudAccountService accountService, CloudSyncService syncService) {
        this.accountService = accountService;
        this.syncService = syncService;
    }

    @GetMapping
    public ApiResponse<List<CloudAccountService.CloudAccountView>> listAccounts() {
        return ApiResponse.ok(accountService.listAll());
    }

    @PostMapping
    public ApiResponse<CloudAccountService.CloudAccountView> createAccount(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody SaveAccountBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(accountService.create(
                body.toServiceRequest(null),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PutMapping("/{id}")
    public ApiResponse<CloudAccountService.CloudAccountView> updateAccount(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody SaveAccountBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(accountService.update(
                id,
                body.toServiceRequest(id),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @DeleteMapping("/{id}")
    public ApiResponse<Void> deleteAccount(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            HttpServletRequest request
    ) {
        accountService.delete(id, authUser.userId(), ClientIpResolver.resolve(request));
        return ApiResponse.ok();
    }

    @PostMapping("/{id}/test")
    public ApiResponse<CloudAccountService.CredentialTestResult> testAccount(@PathVariable String id) {
        return ApiResponse.ok(accountService.testSaved(id));
    }

    @PostMapping("/test-draft")
    public ApiResponse<CloudAccountService.CredentialTestResult> testDraftAccount(@Valid @RequestBody SaveAccountBody body) {
        return ApiResponse.ok(accountService.testDraft(body.toServiceRequest(body.accountId())));
    }

    @PostMapping("/aliyun/regions")
    public ApiResponse<List<RegionOption>> listAliyunRegions(@RequestBody AliyunRegionsBody body) {
        return ApiResponse.ok(accountService.listAliyunRegions(
                new CloudAccountService.AliyunRegionsRequest(body.accountId(), body.accessKeyId(), body.accessKeySecret())
        ));
    }

    @PostMapping("/{id}/sync")
    public ApiResponse<CloudSyncService.AccountSyncSummary> syncAccount(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(syncService.syncAccount(id, authUser.userId(), ClientIpResolver.resolve(request)));
    }

    public record SaveAccountBody(
            String accountId,
            @NotBlank(message = "Account name is required") @Size(max = 64) String name,
            @NotBlank(message = "Provider type is required") String providerType,
            String proxyId,
            String projectId,
            String apiToken,
            String accessKeyId,
            String accessKeySecret,
            String serviceAccountJson,
            List<String> regions,
            Boolean enabled
    ) {
        CloudAccountService.SaveAccountRequest toServiceRequest(String id) {
            return new CloudAccountService.SaveAccountRequest(
                    id, name, providerType, proxyId, projectId, apiToken, accessKeyId, accessKeySecret, serviceAccountJson, regions, enabled
            );
        }
    }

    public record AliyunRegionsBody(String accountId, String accessKeyId, String accessKeySecret) {
    }
}
