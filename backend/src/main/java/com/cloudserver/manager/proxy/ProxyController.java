package com.cloudserver.manager.proxy;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ClientIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/proxies")
public class ProxyController {

    private final ProxyService proxyService;

    public ProxyController(ProxyService proxyService) {
        this.proxyService = proxyService;
    }

    @GetMapping
    public ApiResponse<List<ProxyService.ProxyProfileView>> listProxies() {
        return ApiResponse.ok(proxyService.listAll());
    }

    @PostMapping
    public ApiResponse<ProxyService.ProxyProfileView> createProxy(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody SaveProxyBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(proxyService.create(
                body.toServiceRequest(),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PutMapping("/{id}")
    public ApiResponse<ProxyService.ProxyProfileView> updateProxy(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody SaveProxyBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(proxyService.update(
                id,
                body.toServiceRequest(),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PatchMapping("/{id}/toggle")
    public ApiResponse<ProxyService.ProxyProfileView> toggleProxy(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody ToggleProxyBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(proxyService.toggle(
                id,
                body.enabled(),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @DeleteMapping("/{id}")
    public ApiResponse<Void> deleteProxy(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            HttpServletRequest request
    ) {
        proxyService.delete(id, authUser.userId(), ClientIpResolver.resolve(request));
        return ApiResponse.ok();
    }

    @PostMapping("/{id}/test")
    public ApiResponse<ProxyService.ProxyTestResult> testProxy(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @RequestBody(required = false) TestProxyBody body,
            HttpServletRequest request
    ) {
        String customUrl = body != null ? body.testUrl() : null;
        return ApiResponse.ok(proxyService.testSavedProxy(
                id,
                customUrl,
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PostMapping("/test-draft")
    public ApiResponse<ProxyService.ProxyTestResult> testDraftProxy(@Valid @RequestBody TestDraftBody body) {
        return ApiResponse.ok(proxyService.testDraftProxy(new ProxyService.ProxyTestDraftRequest(
                body.proxyId(),
                body.type(),
                body.host(),
                body.port(),
                body.username(),
                body.password(),
                body.clearAuth(),
                body.testUrl()
        )));
    }

    public record SaveProxyBody(
            @NotBlank(message = "Proxy name is required") @Size(max = 64) String name,
            @NotBlank(message = "Proxy type is required") String type,
            @NotBlank(message = "Proxy host is required") @Size(max = 255) String host,
            @NotNull @Min(1) @Max(65535) Integer port,
            @Size(max = 128) String username,
            @Size(max = 256) String password,
            Boolean clearAuth,
            Boolean enabled
    ) {
        ProxyService.ProxySaveRequest toServiceRequest() {
            return new ProxyService.ProxySaveRequest(name, type, host, port, username, password, clearAuth, enabled);
        }
    }

    public record ToggleProxyBody(@NotNull Boolean enabled) {
    }

    public record TestProxyBody(String testUrl) {
    }

    public record TestDraftBody(
            String proxyId,
            @NotBlank String type,
            @NotBlank String host,
            @NotNull @Min(1) @Max(65535) Integer port,
            String username,
            String password,
            Boolean clearAuth,
            String testUrl
    ) {
    }
}
