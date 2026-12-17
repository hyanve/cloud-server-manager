package com.cloudserver.manager.audit;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.cloudserver.manager.audit.entity.AuditLogEntity;
import com.cloudserver.manager.audit.mapper.AuditLogMapper;
import com.cloudserver.manager.network.GeoIpService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import java.util.Map;

@Service
public class AuditService {

    private final AuditLogMapper auditLogMapper;
    private final ObjectMapper objectMapper;
    private final GeoIpService geoIpService;

    public AuditService(AuditLogMapper auditLogMapper, ObjectMapper objectMapper, GeoIpService geoIpService) {
        this.auditLogMapper = auditLogMapper;
        this.objectMapper = objectMapper;
        this.geoIpService = geoIpService;
    }

    public void record(
            String userId,
            String action,
            String targetType,
            String targetId,
            String clientIp,
            Map<String, Object> detail
    ) {
        AuditLogEntity entity = new AuditLogEntity();
        entity.setUserId(userId);
        entity.setAction(action);
        entity.setTargetType(targetType);
        entity.setTargetId(targetId);
        entity.setClientIp(clientIp);
        entity.setCountryCode(geoIpService.lookupCountryCode(clientIp));
        entity.setCreatedAt(System.currentTimeMillis());
        if (detail != null && !detail.isEmpty()) {
            try {
                entity.setDetailJson(objectMapper.writeValueAsString(detail));
            } catch (JsonProcessingException ignored) {
                entity.setDetailJson("{}");
            }
        }
        auditLogMapper.insert(entity);
    }

    public Page<AuditLogEntity> queryPage(long page, long size, String action) {
        return queryPage(page, size, action, null, null, null, null, null);
    }

    public Page<AuditLogEntity> queryPage(
            long page,
            long size,
            String action,
            String targetType,
            String clientIp,
            String keyword,
            Long startTime,
            Long endTime
    ) {
        String trimmedAction = trimToNull(action);
        String trimmedTargetType = trimToNull(targetType);
        String trimmedIp = trimToNull(clientIp);
        String trimmedKeyword = trimToNull(keyword);

        LambdaQueryWrapper<AuditLogEntity> wrapper = new LambdaQueryWrapper<AuditLogEntity>()
                .eq(trimmedAction != null, AuditLogEntity::getAction, trimmedAction)
                .eq(trimmedTargetType != null, AuditLogEntity::getTargetType, trimmedTargetType)
                .like(trimmedIp != null, AuditLogEntity::getClientIp, trimmedIp)
                .ge(startTime != null, AuditLogEntity::getCreatedAt, startTime)
                .le(endTime != null, AuditLogEntity::getCreatedAt, endTime);
        if (trimmedKeyword != null) {
            wrapper.and(w -> w.like(AuditLogEntity::getTargetId, trimmedKeyword)
                    .or()
                    .like(AuditLogEntity::getDetailJson, trimmedKeyword));
        }
        wrapper.orderByDesc(AuditLogEntity::getCreatedAt)
                .orderByDesc(AuditLogEntity::getId);
        return auditLogMapper.selectPage(Page.of(Math.max(1, page), Math.min(100, Math.max(1, size))), wrapper);
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
