package com.cloudserver.manager.securitygroup.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.cloudserver.manager.securitygroup.entity.SecurityGroupEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface SecurityGroupMapper extends BaseMapper<SecurityGroupEntity> {
}
