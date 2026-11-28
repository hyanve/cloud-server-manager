package com.cloudserver.manager.compute.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;

@TableName("server_instances")
public class ServerInstanceEntity {

    @TableId(type = IdType.INPUT)
    private String id;
    private String accountId;
    private String providerType;
    private String resourceKind;
    private String remoteId;
    private String name;
    private String hostname;
    private String status;
    private String region;
    private Integer cpuCores;
    private Integer memoryMib;
    private Integer diskGib;
    private String osName;
    private String ipv4Public;
    private String ipv6Public;
    private String ipv4Private;
    private String countryCode;
    private String securityGroupIdsJson;
    private String extJson;
    private String sshHostOverride;
    private Integer sshPort;
    private String sshUsername;
    private String sshCredentialId;
    private String sshProxyId;
    private String sshHostKeyFingerprint;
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

    public String getHostname() {
        return hostname;
    }

    public void setHostname(String hostname) {
        this.hostname = hostname;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getRegion() {
        return region;
    }

    public void setRegion(String region) {
        this.region = region;
    }

    public Integer getCpuCores() {
        return cpuCores;
    }

    public void setCpuCores(Integer cpuCores) {
        this.cpuCores = cpuCores;
    }

    public Integer getMemoryMib() {
        return memoryMib;
    }

    public void setMemoryMib(Integer memoryMib) {
        this.memoryMib = memoryMib;
    }

    public Integer getDiskGib() {
        return diskGib;
    }

    public void setDiskGib(Integer diskGib) {
        this.diskGib = diskGib;
    }

    public String getOsName() {
        return osName;
    }

    public void setOsName(String osName) {
        this.osName = osName;
    }

    public String getIpv4Public() {
        return ipv4Public;
    }

    public void setIpv4Public(String ipv4Public) {
        this.ipv4Public = ipv4Public;
    }

    public String getIpv6Public() {
        return ipv6Public;
    }

    public void setIpv6Public(String ipv6Public) {
        this.ipv6Public = ipv6Public;
    }

    public String getIpv4Private() {
        return ipv4Private;
    }

    public void setIpv4Private(String ipv4Private) {
        this.ipv4Private = ipv4Private;
    }

    public String getCountryCode() {
        return countryCode;
    }

    public void setCountryCode(String countryCode) {
        this.countryCode = countryCode;
    }

    public String getSecurityGroupIdsJson() {
        return securityGroupIdsJson;
    }

    public void setSecurityGroupIdsJson(String securityGroupIdsJson) {
        this.securityGroupIdsJson = securityGroupIdsJson;
    }

    public String getExtJson() {
        return extJson;
    }

    public void setExtJson(String extJson) {
        this.extJson = extJson;
    }

    public String getSshHostOverride() {
        return sshHostOverride;
    }

    public void setSshHostOverride(String sshHostOverride) {
        this.sshHostOverride = sshHostOverride;
    }

    public Integer getSshPort() {
        return sshPort;
    }

    public void setSshPort(Integer sshPort) {
        this.sshPort = sshPort;
    }

    public String getSshUsername() {
        return sshUsername;
    }

    public void setSshUsername(String sshUsername) {
        this.sshUsername = sshUsername;
    }

    public String getSshCredentialId() {
        return sshCredentialId;
    }

    public void setSshCredentialId(String sshCredentialId) {
        this.sshCredentialId = sshCredentialId;
    }

    public String getSshProxyId() {
        return sshProxyId;
    }

    public void setSshProxyId(String sshProxyId) {
        this.sshProxyId = sshProxyId;
    }

    public String getSshHostKeyFingerprint() {
        return sshHostKeyFingerprint;
    }

    public void setSshHostKeyFingerprint(String sshHostKeyFingerprint) {
        this.sshHostKeyFingerprint = sshHostKeyFingerprint;
    }

    public Long getSyncedAt() {
        return syncedAt;
    }

    public void setSyncedAt(Long syncedAt) {
        this.syncedAt = syncedAt;
    }
}
