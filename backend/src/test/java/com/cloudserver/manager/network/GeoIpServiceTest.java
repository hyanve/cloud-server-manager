package com.cloudserver.manager.network;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class GeoIpServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void shouldClassifyPrivateAndHandleMissingDatabaseGracefully() {
        CsmProperties props = new CsmProperties();
        props.setDataDir(tempDir.toString());
        GeoIpService service = new GeoIpService(props);

        GeoIpService.GeoIpInfo loopback = service.lookup("127.0.0.1/32");
        assertNotNull(loopback);
        assertTrue(loopback.isPrivate());
        assertNull(loopback.countryCode());

        GeoIpService.GeoIpInfo lan = service.lookup("192.168.10.5");
        assertNotNull(lan);
        assertTrue(lan.isPrivate());

        GeoIpService.GeoIpInfo cgnat = service.lookup("100.64.1.2");
        assertNotNull(cgnat);
        assertTrue(cgnat.isPrivate());

        GeoIpService.GeoIpInfo ula = service.lookup("fc00::1");
        assertNotNull(ula);
        assertTrue(ula.isPrivate());

        // Hostname / invalid input must not trigger DNS or throw
        GeoIpService.GeoIpInfo invalid = service.lookup("not-an-ip.example.com");
        assertNotNull(invalid);
        assertFalse(invalid.isPrivate());
        assertNull(invalid.countryCode());

        // Deduplicates and normalizes CIDR suffixes in batch lookup
        List<GeoIpService.GeoIpInfo> batch = service.lookupBatch(List.of("127.0.0.1/32", "127.0.0.1", "8.8.8.8/32"));
        assertEquals(2, batch.size());
        assertEquals("127.0.0.1", batch.get(0).ip());
        assertEquals("8.8.8.8", batch.get(1).ip());
    }

    @Test
    void shouldRejectInvalidMmdbUpload() {
        CsmProperties props = new CsmProperties();
        props.setDataDir(tempDir.toString());
        GeoIpService service = new GeoIpService(props);

        BizException emptyEx = assertThrows(BizException.class, () -> service.replaceDatabase(new byte[0]));
        assertEquals(ErrorCode.BAD_REQUEST, emptyEx.getErrorCode());

        BizException corruptEx = assertThrows(
                BizException.class,
                () -> service.replaceDatabase("invalid-mmdb-data".getBytes(StandardCharsets.UTF_8))
        );
        assertEquals(ErrorCode.BAD_REQUEST, corruptEx.getErrorCode());
    }
}
