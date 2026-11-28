package com.cloudserver.manager.proxy.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;

@TableName("proxy_profiles")
public class ProxyProfileEntity {

    @TableId(type = IdType.INPUT)
    private String id;
    private String name;
    private String type;
    private String host;
    private Integer port;
    private Boolean hasAuth;
    private byte[] authEnc;
    private Boolean enabled;
    private String lastTestStatus;
    private Long lastTestLatencyMs;
    private String lastExitIp;
    private String lastExitCountry;
    private String lastTestError;
    private Long lastTestedAt;
    private Long createdAt;
    private Long updatedAt;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getType() {
        return type;
    }

    public void setType(String type) {
        this.type = type;
    }

    public String getHost() {
        return host;
    }

    public void setHost(String host) {
        this.host = host;
    }

    public Integer getPort() {
        return port;
    }

    public void setPort(Integer port) {
        this.port = port;
    }

    public Boolean getHasAuth() {
        return hasAuth;
    }

    public void setHasAuth(Boolean hasAuth) {
        this.hasAuth = hasAuth;
    }

    public byte[] getAuthEnc() {
        return authEnc;
    }

    public void setAuthEnc(byte[] authEnc) {
        this.authEnc = authEnc;
    }

    public Boolean getEnabled() {
        return enabled;
    }

    public void setEnabled(Boolean enabled) {
        this.enabled = enabled;
    }

    public String getLastTestStatus() {
        return lastTestStatus;
    }

    public void setLastTestStatus(String lastTestStatus) {
        this.lastTestStatus = lastTestStatus;
    }

    public Long getLastTestLatencyMs() {
        return lastTestLatencyMs;
    }

    public void setLastTestLatencyMs(Long lastTestLatencyMs) {
        this.lastTestLatencyMs = lastTestLatencyMs;
    }

    public String getLastExitIp() {
        return lastExitIp;
    }

    public void setLastExitIp(String lastExitIp) {
        this.lastExitIp = lastExitIp;
    }

    public String getLastExitCountry() {
        return lastExitCountry;
    }

    public void setLastExitCountry(String lastExitCountry) {
        this.lastExitCountry = lastExitCountry;
    }

    public String getLastTestError() {
        return lastTestError;
    }

    public void setLastTestError(String lastTestError) {
        this.lastTestError = lastTestError;
    }

    public Long getLastTestedAt() {
        return lastTestedAt;
    }

    public void setLastTestedAt(Long lastTestedAt) {
        this.lastTestedAt = lastTestedAt;
    }

    public Long getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Long createdAt) {
        this.createdAt = createdAt;
    }

    public Long getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Long updatedAt) {
        this.updatedAt = updatedAt;
    }
}
