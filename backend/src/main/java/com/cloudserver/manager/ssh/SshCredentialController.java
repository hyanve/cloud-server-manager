package com.cloudserver.manager.ssh;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ClientIpResolver;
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
@RequestMapping("/api/v1/ssh/credentials")
public class SshCredentialController {

    private final SshCredentialService credentialService;

    public SshCredentialController(SshCredentialService credentialService) {
        this.credentialService = credentialService;
    }

    @GetMapping
    public ApiResponse<List<SshCredentialService.SshCredentialView>> listAll() {
        return ApiResponse.ok(credentialService.listAll());
    }

    @PostMapping
    public ApiResponse<SshCredentialService.SshCredentialView> create(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody SaveCredentialBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(credentialService.create(body.toRequest(), authUser.userId(), ClientIpResolver.resolve(request)));
    }

    @PostMapping("/generate")
    public ApiResponse<SshCredentialService.SshCredentialView> generateEd25519(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody GenerateKeyBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(credentialService.generateEd25519(
                new SshCredentialService.GenerateRequest(
                        body.name(),
                        body.defaultUsername(),
                        body.comment(),
                        body.description()
                ),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PutMapping("/{id}")
    public ApiResponse<SshCredentialService.SshCredentialView> update(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody SaveCredentialBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(credentialService.update(id, body.toRequest(), authUser.userId(), ClientIpResolver.resolve(request)));
    }

    @DeleteMapping("/{id}")
    public ApiResponse<Void> delete(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            HttpServletRequest request
    ) {
        credentialService.delete(id, authUser.userId(), ClientIpResolver.resolve(request));
        return ApiResponse.ok(null);
    }

    public record SaveCredentialBody(
            @NotBlank @Size(max = 64) String name,
            @NotBlank String authType,
            @Size(max = 64) String defaultUsername,
            String password,
            String privateKey,
            String passphrase,
            @Size(max = 256) String description
    ) {
        SshCredentialService.SaveRequest toRequest() {
            return new SshCredentialService.SaveRequest(
                    name,
                    authType,
                    defaultUsername,
                    password,
                    privateKey,
                    passphrase,
                    description
            );
        }
    }

    public record GenerateKeyBody(
            @NotBlank @Size(max = 64) String name,
            @Size(max = 64) String defaultUsername,
            @Size(max = 128) String comment,
            @Size(max = 256) String description
    ) {
    }
}
