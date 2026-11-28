package com.cloudserver.manager.compute.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.cloudserver.manager.compute.entity.ServerInstanceEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface ServerInstanceMapper extends BaseMapper<ServerInstanceEntity> {
}
