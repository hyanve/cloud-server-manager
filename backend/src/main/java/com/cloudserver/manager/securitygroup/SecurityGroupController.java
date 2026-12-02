package com.cloudserver.manager.securitygroup;

import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.provider.AddRuleCommand;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/security-groups")
public class SecurityGroupController {

    private final SecurityGroupService sgService;

    public SecurityGroupController(SecurityGroupService sgService) {
        this.sgService = sgService;
    }

    @GetMapping
    public ApiResponse<List<SecurityGroupService.SecurityGroupSummaryView>> listGroups(
            @RequestParam(required = false) String accountId,
            @RequestParam(required = false) String providerType,
            @RequestParam(required = false) String serverId,
            @RequestParam(required = false) String q
    ) {
        return ApiResponse.ok(sgService.listGroups(accountId, providerType, serverId, q));
    }

    @GetMapping("/{id}")
    public ApiResponse<SecurityGroupService.SecurityGroupDetailView> getDetail(@PathVariable String id) {
        return ApiResponse.ok(sgService.getDetail(id));
    }

    @PostMapping("/{id}/refresh")
    public ApiResponse<SecurityGroupService.SecurityGroupDetailView> refreshGroup(@PathVariable String id) {
        return ApiResponse.ok(sgService.refreshGroup(id));
    }

    @PostMapping("/{id}/rules")
    public ApiResponse<SecurityGroupService.RuleOperationView> addRules(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody AddRulesBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(sgService.addRules(
                id,
                body.rules(),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PutMapping("/{id}/rules")
    public ApiResponse<SecurityGroupService.RuleOperationView> updateRule(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody UpdateRuleBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(sgService.updateRule(
                id,
                body.ruleId(),
                body.rule(),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @DeleteMapping("/{id}/rules")
    public ApiResponse<SecurityGroupService.RuleOperationView> deleteRule(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @RequestParam(defaultValue = "inbound") String direction,
            @RequestParam @NotBlank String ruleId,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(sgService.deleteRule(
                id,
                direction,
                ruleId,
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    @PatchMapping("/{id}/rules/toggle")
    public ApiResponse<SecurityGroupService.RuleOperationView> toggleRule(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @PathVariable String id,
            @Valid @RequestBody ToggleRuleBody body,
            HttpServletRequest request
    ) {
        return ApiResponse.ok(sgService.toggleRuleEnabled(
                id,
                body.ruleId(),
                body.enabled(),
                authUser.userId(),
                ClientIpResolver.resolve(request)
        ));
    }

    public record AddRulesBody(
            @NotEmpty(message = "Rules list must not be empty")
            List<AddRuleCommand> rules
    ) {
    }

    public record UpdateRuleBody(
            @NotBlank(message = "ruleId is required")
            String ruleId,
            @NotNull(message = "rule is required")
            AddRuleCommand rule
    ) {
    }

    public record ToggleRuleBody(
            @NotBlank(message = "ruleId is required")
            String ruleId,
            @NotNull(message = "enabled is required")
            Boolean enabled
    ) {
    }
}
