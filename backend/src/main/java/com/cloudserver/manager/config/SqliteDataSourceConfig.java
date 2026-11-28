package com.cloudserver.manager.config;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteDataSource;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

@Configuration
public class SqliteDataSourceConfig {

    @Bean
    public DataSource dataSource(CsmProperties properties) throws IOException {
        Path dataDir = Paths.get(properties.getDataDir()).toAbsolutePath().normalize();
        Files.createDirectories(dataDir);
        Path dbFile = dataDir.resolve("csm.db");

        SQLiteConfig sqliteConfig = new SQLiteConfig();
        sqliteConfig.setJournalMode(SQLiteConfig.JournalMode.WAL);
        sqliteConfig.setSynchronous(SQLiteConfig.SynchronousMode.NORMAL);
        sqliteConfig.setBusyTimeout(5000);
        sqliteConfig.enforceForeignKeys(true);

        SQLiteDataSource sqliteDataSource = new SQLiteDataSource(sqliteConfig);
        sqliteDataSource.setUrl("jdbc:sqlite:" + dbFile);

        HikariConfig hikariConfig = new HikariConfig();
        hikariConfig.setPoolName("csm-sqlite-pool");
        hikariConfig.setDataSource(sqliteDataSource);
        hikariConfig.setMaximumPoolSize(4);
        hikariConfig.setMinimumIdle(1);
        hikariConfig.setConnectionTestQuery("SELECT 1");
        return new HikariDataSource(hikariConfig);
    }
}
