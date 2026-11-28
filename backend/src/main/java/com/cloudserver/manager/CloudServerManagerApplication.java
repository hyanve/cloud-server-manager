package com.cloudserver.manager;

import com.cloudserver.manager.config.CsmProperties;
import org.mybatis.spring.annotation.MapperScan;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableConfigurationProperties(CsmProperties.class)
@MapperScan("com.cloudserver.manager.**.mapper")
@EnableScheduling
public class CloudServerManagerApplication {

    public static void main(String[] args) {
        SpringApplication.run(CloudServerManagerApplication.class, args);
    }
}
