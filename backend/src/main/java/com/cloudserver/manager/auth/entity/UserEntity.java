package com.cloudserver.manager.auth.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;

@TableName("users")
public class UserEntity {

    @TableId(type = IdType.INPUT)
    private String id;
    private String username;
    private String passwordVerifier;
    private byte[] totpSecretEnc;
    private Boolean totpEnabled;
    private String recoveryCodesJson;
    private Long lastTotpWindow;
    private Boolean setupCompleted;
    private Long createdAt;
    private Long updatedAt;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getPasswordVerifier() {
        return passwordVerifier;
    }

    public void setPasswordVerifier(String passwordVerifier) {
        this.passwordVerifier = passwordVerifier;
    }

    public byte[] getTotpSecretEnc() {
        return totpSecretEnc;
    }

    public void setTotpSecretEnc(byte[] totpSecretEnc) {
        this.totpSecretEnc = totpSecretEnc;
    }

    public Boolean getTotpEnabled() {
        return totpEnabled;
    }

    public void setTotpEnabled(Boolean totpEnabled) {
        this.totpEnabled = totpEnabled;
    }

    public String getRecoveryCodesJson() {
        return recoveryCodesJson;
    }

    public void setRecoveryCodesJson(String recoveryCodesJson) {
        this.recoveryCodesJson = recoveryCodesJson;
    }

    public Long getLastTotpWindow() {
        return lastTotpWindow;
    }

    public void setLastTotpWindow(Long lastTotpWindow) {
        this.lastTotpWindow = lastTotpWindow;
    }

    public Boolean getSetupCompleted() {
        return setupCompleted;
    }

    public void setSetupCompleted(Boolean setupCompleted) {
        this.setupCompleted = setupCompleted;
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
