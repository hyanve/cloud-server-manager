package com.cloudserver.manager.securitygroup;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.provider.AddRuleCommand;
import com.cloudserver.manager.securitygroup.entity.RulePresetEntity;
import com.cloudserver.manager.securitygroup.mapper.RulePresetMapper;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class RulePresetService {

    private final RulePresetMapper presetMapper;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public RulePresetService(RulePresetMapper presetMapper, AuditService auditService, ObjectMapper objectMapper) {
        this.presetMapper = presetMapper;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    public List<RulePresetView> listAll() {
        return presetMapper.selectList(
                new LambdaQueryWrapper<RulePresetEntity>()
                        .orderByDesc(RulePresetEntity::getBuiltin)
                        .orderByAsc(RulePresetEntity::getName)
        ).stream().map(this::toView).toList();
    }

    public RulePresetView create(SavePresetRequest req, String userId, String clientIp) {
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, null);
        if (req.rules() == null || req.rules().isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Preset must contain at least one rule");
        }

        long now = System.currentTimeMillis();
        RulePresetEntity entity = new RulePresetEntity();
        entity.setId(UUID.randomUUID().toString());
        entity.setName(cleanName);
        entity.setDescription(req.description() != null ? req.description().trim() : "");
        entity.setBuiltin(false);
        entity.setRulesTemplateJson(writeRules(req.rules()));
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        presetMapper.insert(entity);

        auditService.record(userId, "preset.created", "rule_preset", entity.getId(), clientIp, Map.of("name", cleanName));
        return toView(entity);
    }

    public RulePresetView update(String id, SavePresetRequest req, String userId, String clientIp) {
        RulePresetEntity existing = requireEntity(id);
        if (Boolean.TRUE.equals(existing.getBuiltin())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Built-in rule presets cannot be modified");
        }
        String cleanName = req.name().trim();
        ensureUniqueName(cleanName, id);
        if (req.rules() == null || req.rules().isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Preset must contain at least one rule");
        }

        existing.setName(cleanName);
        existing.setDescription(req.description() != null ? req.description().trim() : "");
        existing.setRulesTemplateJson(writeRules(req.rules()));
        existing.setUpdatedAt(System.currentTimeMillis());
        presetMapper.updateById(existing);

        auditService.record(userId, "preset.updated", "rule_preset", id, clientIp, Map.of("name", cleanName));
        return toView(existing);
    }

    public void delete(String id, String userId, String clientIp) {
        RulePresetEntity existing = requireEntity(id);
        if (Boolean.TRUE.equals(existing.getBuiltin())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Built-in rule presets cannot be deleted");
        }
        presetMapper.deleteById(id);
        auditService.record(userId, "preset.deleted", "rule_preset", id, clientIp, Map.of("name", existing.getName()));
    }

    private RulePresetEntity requireEntity(String id) {
        RulePresetEntity entity = presetMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Rule preset not found");
        }
        return entity;
    }

    private void ensureUniqueName(String name, String excludeId) {
        LambdaQueryWrapper<RulePresetEntity> wrapper = new LambdaQueryWrapper<RulePresetEntity>()
                .eq(RulePresetEntity::getName, name);
        if (excludeId != null) {
            wrapper.ne(RulePresetEntity::getId, excludeId);
        }
        if (presetMapper.selectCount(wrapper) > 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Preset name already exists: " + name);
        }
    }

    private RulePresetView toView(RulePresetEntity entity) {
        return new RulePresetView(
                entity.getId(),
                entity.getName(),
                entity.getDescription(),
                Boolean.TRUE.equals(entity.getBuiltin()),
                readRules(entity.getRulesTemplateJson()),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }

    private String writeRules(List<AddRuleCommand> rules) {
        try {
            return objectMapper.writeValueAsString(rules);
        } catch (JsonProcessingException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "Failed to serialize preset rules");
        }
    }

    private List<AddRuleCommand> readRules(String json) {
        if (json == null || json.isBlank()) return Collections.emptyList();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return Collections.emptyList();
        }
    }

    public record SavePresetRequest(String name, String description, List<AddRuleCommand> rules) {
    }

    public record RulePresetView(
            String id,
            String name,
            String description,
            boolean builtin,
            List<AddRuleCommand> rules,
            long createdAt,
            long updatedAt
    ) {
    }
}
