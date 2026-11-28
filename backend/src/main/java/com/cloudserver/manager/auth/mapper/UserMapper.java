package com.cloudserver.manager.auth.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.cloudserver.manager.auth.entity.UserEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface UserMapper extends BaseMapper<UserEntity> {
}
