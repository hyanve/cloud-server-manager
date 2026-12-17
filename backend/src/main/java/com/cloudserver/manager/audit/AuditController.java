package com.cloudserver.manager.audit;

import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.cloudserver.manager.audit.entity.AuditLogEntity;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.network.GeoIpService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/audit")
public class AuditController {

    private final AuditService auditService;
    private final GeoIpService geoIpService;

    public AuditController(AuditService auditService, GeoIpService geoIpService) {
        this.auditService = auditService;
        this.geoIpService = geoIpService;
    }

    @GetMapping("/logs")
    public ApiResponse<AuditLogPageResponse> listLogs(
            @RequestParam(defaultValue = "1") long page,
            @RequestParam(defaultValue = "20") long size,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String targetType,
            @RequestParam(required = false) String clientIp,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) Long startTime,
            @RequestParam(required = false) Long endTime
    ) {
        Page<AuditLogEntity> result = auditService.queryPage(
                page,
                size,
                action,
                targetType,
                clientIp,
                keyword,
                startTime,
                endTime
        );
        List<AuditLogItem> items = result.getRecords().stream()
                .map(e -> new AuditLogItem(
                        e.getId(),
                        e.getUserId(),
                        e.getAction(),
                        e.getTargetType(),
                        e.getTargetId(),
                        e.getClientIp(),
                        e.getCountryCode() != null ? e.getCountryCode() : geoIpService.lookupCountryCode(e.getClientIp()),
                        e.getDetailJson(),
                        e.getCreatedAt()
                ))
                .toList();
        return ApiResponse.ok(new AuditLogPageResponse(items, result.getTotal(), result.getCurrent(), result.getSize()));
    }

    public record AuditLogItem(
            Long id,
            String userId,
            String action,
            String targetType,
            String targetId,
            String clientIp,
            String countryCode,
            String detailJson,
            Long createdAt
    ) {
    }

    public record AuditLogPageResponse(List<AuditLogItem> items, long total, long page, long size) {
    }
}
