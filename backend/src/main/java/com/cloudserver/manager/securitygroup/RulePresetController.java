package com.cloudserver.manager.securitygroup;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.provider.AddRuleCommand;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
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
@RequestMapping("/api/v1/rule-presets")
public class RulePresetController {

    private final RulePresetService presetService;

    public RulePresetController(RulePresetService presetService) {
        this.presetService = presetService;
    }

    @GetMapping
    public ApiResponse<List<RulePresetService.RulePresetView>> listPresets() {
        return ApiResponse.ok(presetService.listAll());
    }

    @PostMapping
    public ApiResponse<RulePresetService.RulePresetView> createPreset(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @Valid @RequestBody SavePresetBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(presetService.create(
                new RulePresetService.SavePresetRequest(body.name(), body.description(), body.rules()),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PutMapping("/{id}")
    public ApiResponse<RulePresetService.RulePresetView> updatePreset(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody SavePresetBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(presetService.update(
                id,
                new RulePresetService.SavePresetRequest(body.name(), body.description(), body.rules()),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @DeleteMapping("/{id}")
    public ApiResponse<Void> deletePreset(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            HttpServletRequest request
    ) {
        presetService.delete(id, authUser.userId(), ClientIpResolver.resolve(request));
        return ApiResponse.ok();
    }

    public record SavePresetBody(
            @NotBlank(message = "Preset name is required") @Size(max = 64) String name,
            @Size(max = 255) String description,
            @NotEmpty(message = "Preset rules must not be empty") List<AddRuleCommand> rules
    ) {
    }
}
