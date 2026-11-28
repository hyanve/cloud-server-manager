package com.cloudserver.manager.vault.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;

@TableName("vault_meta")
public class VaultMetaEntity {

    @TableId(type = IdType.INPUT)
    private Integer id;
    private byte[] kdfSalt;
    private Integer kdfMemoryKb;
    private Integer kdfIterations;
    private Integer kdfParallelism;
    private byte[] wrappedDek;
    private Long updatedAt;

    public Integer getId() {
        return id;
    }

    public void setId(Integer id) {
        this.id = id;
    }

    public byte[] getKdfSalt() {
        return kdfSalt;
    }

    public void setKdfSalt(byte[] kdfSalt) {
        this.kdfSalt = kdfSalt;
    }

    public Integer getKdfMemoryKb() {
        return kdfMemoryKb;
    }

    public void setKdfMemoryKb(Integer kdfMemoryKb) {
        this.kdfMemoryKb = kdfMemoryKb;
    }

    public Integer getKdfIterations() {
        return kdfIterations;
    }

    public void setKdfIterations(Integer kdfIterations) {
        this.kdfIterations = kdfIterations;
    }

    public Integer getKdfParallelism() {
        return kdfParallelism;
    }

    public void setKdfParallelism(Integer kdfParallelism) {
        this.kdfParallelism = kdfParallelism;
    }

    public byte[] getWrappedDek() {
        return wrappedDek;
    }

    public void setWrappedDek(byte[] wrappedDek) {
        this.wrappedDek = wrappedDek;
    }

    public Long getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Long updatedAt) {
        this.updatedAt = updatedAt;
    }
}
