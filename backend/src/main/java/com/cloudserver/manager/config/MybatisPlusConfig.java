package com.cloudserver.manager.config;

import com.baomidou.mybatisplus.annotation.DbType;
import com.baomidou.mybatisplus.autoconfigure.ConfigurationCustomizer;
import com.baomidou.mybatisplus.extension.plugins.MybatisPlusInterceptor;
import com.baomidou.mybatisplus.extension.plugins.inner.PaginationInnerInterceptor;
import org.apache.ibatis.type.ByteArrayTypeHandler;
import org.apache.ibatis.type.JdbcType;
import org.apache.ibatis.type.TypeHandlerRegistry;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class MybatisPlusConfig {

    @Bean
    public MybatisPlusInterceptor mybatisPlusInterceptor() {
        MybatisPlusInterceptor interceptor = new MybatisPlusInterceptor();
        interceptor.addInnerInterceptor(new PaginationInnerInterceptor(DbType.SQLITE));
        return interceptor;
    }

    @Bean
    public ConfigurationCustomizer sqliteBlobTypeHandlerCustomizer() {
        return configuration -> {
            TypeHandlerRegistry registry = configuration.getTypeHandlerRegistry();
            ByteArrayTypeHandler byteArrayTypeHandler = new ByteArrayTypeHandler();
            registry.register(byte[].class, byteArrayTypeHandler);
            registry.register(byte[].class, JdbcType.BLOB, byteArrayTypeHandler);
            registry.register(byte[].class, JdbcType.LONGVARBINARY, byteArrayTypeHandler);
            registry.register(byte[].class, JdbcType.VARBINARY, byteArrayTypeHandler);
            registry.register(byte[].class, JdbcType.BINARY, byteArrayTypeHandler);
            registry.register(JdbcType.BLOB, byteArrayTypeHandler);
        };
    }
}
