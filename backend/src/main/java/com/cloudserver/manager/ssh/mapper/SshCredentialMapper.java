package com.cloudserver.manager.ssh.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.cloudserver.manager.ssh.entity.SshCredentialEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface SshCredentialMapper extends BaseMapper<SshCredentialEntity> {
}
