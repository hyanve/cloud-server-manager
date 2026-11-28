package com.cloudserver.manager.securitygroup.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;

@TableName("security_groups")
public class SecurityGroupEntity {

    @TableId(type = IdType.INPUT)
    private String id;
    private String accountId;
    private String providerType;
    private String resourceKind;
    private String remoteId;
    private String name;
    private String region;
    private String description;
    private String defaultInboundPolicy;
    private String defaultOutboundPolicy;
    private String rulesJson;
    private String boundServerIdsJson;
    private Long syncedAt;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getAccountId() {
        return accountId;
    }

    public void setAccountId(String accountId) {
        this.accountId = accountId;
    }

    public String getProviderType() {
        return providerType;
    }

    public void setProviderType(String providerType) {
        this.providerType = providerType;
    }

    public String getResourceKind() {
        return resourceKind;
    }

    public void setResourceKind(String resourceKind) {
        this.resourceKind = resourceKind;
    }

    public String getRemoteId() {
        return remoteId;
    }

    public void setRemoteId(String remoteId) {
        this.remoteId = remoteId;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getRegion() {
        return region;
    }

    public void setRegion(String region) {
        this.region = region;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getDefaultInboundPolicy() {
        return defaultInboundPolicy;
    }

    public void setDefaultInboundPolicy(String defaultInboundPolicy) {
        this.defaultInboundPolicy = defaultInboundPolicy;
    }

    public String getDefaultOutboundPolicy() {
        return defaultOutboundPolicy;
    }

    public void setDefaultOutboundPolicy(String defaultOutboundPolicy) {
        this.defaultOutboundPolicy = defaultOutboundPolicy;
    }

    public String getRulesJson() {
        return rulesJson;
    }

    public void setRulesJson(String rulesJson) {
        this.rulesJson = rulesJson;
    }

    public String getBoundServerIdsJson() {
        return boundServerIdsJson;
    }

    public void setBoundServerIdsJson(String boundServerIdsJson) {
        this.boundServerIdsJson = boundServerIdsJson;
    }

    public Long getSyncedAt() {
        return syncedAt;
    }

    public void setSyncedAt(Long syncedAt) {
        this.syncedAt = syncedAt;
    }
}
