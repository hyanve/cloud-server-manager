package com.cloudserver.manager.network;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.maxmind.db.CHMCache;
import com.maxmind.geoip2.DatabaseReader;
import com.maxmind.geoip2.model.CountryResponse;
import com.maxmind.geoip2.record.Country;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.regex.Pattern;

@Service
public class GeoIpService {

    private static final Logger log = LoggerFactory.getLogger(GeoIpService.class);
    private static final int MAX_MMDB_BYTES = 32 * 1024 * 1024;
    private static final Pattern IPV4_LITERAL = Pattern.compile(
            "^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$"
    );
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:.]+$");

    private final CsmProperties properties;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    private DatabaseReader reader;
    private GeoIpDbStatus dbStatus = new GeoIpDbStatus(false, "none", null, null, null);

    public GeoIpService(CsmProperties properties) {
        this.properties = properties;
    }

    @PostConstruct
    public void init() {
        String configuredPath = properties.getNetwork().getGeoipFile();
        if (configuredPath != null && !configuredPath.isBlank()) {
            Path path = Paths.get(configuredPath.trim()).toAbsolutePath().normalize();
            if (Files.isRegularFile(path) && tryLoadFromPath(path, "custom:" + path)) {
                return;
            }
        }

        Path dataDirMmdb = Paths.get(properties.getDataDir()).toAbsolutePath().normalize().resolve("geoip-country.mmdb");
        if (Files.isRegularFile(dataDirMmdb) && tryLoadFromPath(dataDirMmdb, "data-dir:" + dataDirMmdb)) {
            return;
        }

        ClassPathResource bundled = new ClassPathResource("geoip/geoip-country.mmdb");
        if (bundled.exists()) {
            try (InputStream in = bundled.getInputStream()) {
                byte[] bytes = in.readAllBytes();
                loadFromBytes(bytes, "bundled:classpath");
                return;
            } catch (Exception e) {
                log.warn("Failed to load bundled GeoIP database: {}", e.getMessage());
            }
        }

        log.info("No offline GeoIP .mmdb database found; country flags will remain empty until uploaded.");
    }

    @PreDestroy
    public void close() {
        lock.writeLock().lock();
        try {
            if (reader != null) {
                try {
                    reader.close();
                } catch (IOException ignored) {
                }
                reader = null;
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public GeoIpDbStatus getDatabaseStatus() {
        lock.readLock().lock();
        try {
            return dbStatus;
        } finally {
            lock.readLock().unlock();
        }
    }

    public GeoIpDbStatus replaceDatabase(byte[] mmdbBytes) {
        if (mmdbBytes == null || mmdbBytes.length == 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Uploaded GeoIP file is empty");
        }
        if (mmdbBytes.length > MAX_MMDB_BYTES) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Uploaded GeoIP file exceeds 32MB limit");
        }

        DatabaseReader candidate;
        try {
            candidate = new DatabaseReader.Builder(new ByteArrayInputStream(mmdbBytes))
                    .withCache(new CHMCache())
                    .build();
            candidate.tryCountry(InetAddress.getByName("8.8.8.8"));
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid MaxMind .mmdb database file: " + e.getMessage());
        }

        Path dataDir = Paths.get(properties.getDataDir()).toAbsolutePath().normalize();
        Path target = dataDir.resolve("geoip-country.mmdb");
        Path tmp = dataDir.resolve("geoip-country.mmdb.tmp");
        try {
            Files.createDirectories(dataDir);
            Files.write(tmp, mmdbBytes);
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException ex) {
                closeQuietly(candidate);
                throw new BizException(ErrorCode.INTERNAL_ERROR, "Failed to persist GeoIP file: " + ex.getMessage());
            }
        }

        GeoIpDbStatus nextStatus = buildStatus(candidate, "data-dir:" + target, (long) mmdbBytes.length);
        swapReader(candidate, nextStatus);
        return nextStatus;
    }

    public String lookupCountryCode(String rawIp) {
        GeoIpInfo info = lookup(rawIp);
        return info != null ? info.countryCode() : null;
    }

    public GeoIpInfo lookup(String rawIp) {
        String cleanIp = normalizeIpString(rawIp);
        if (cleanIp == null) {
            return null;
        }

        InetAddress inetAddress = parseNumericIp(cleanIp);
        if (inetAddress == null) {
            return new GeoIpInfo(cleanIp, null, null, null, false);
        }

        if (isPrivateOrLoopback(inetAddress)) {
            return new GeoIpInfo(cleanIp, null, "本地/内网", "Local/Private", true);
        }

        lock.readLock().lock();
        try {
            if (reader == null) {
                return new GeoIpInfo(cleanIp, null, null, null, false);
            }
            Optional<CountryResponse> responseOpt = reader.tryCountry(inetAddress);
            if (responseOpt.isEmpty()) {
                return new GeoIpInfo(cleanIp, null, null, null, false);
            }
            CountryResponse response = responseOpt.get();
            Country country = pickStandardIsoCountry(response.getCountry(), response.getRegisteredCountry());
            if (country == null) {
                return new GeoIpInfo(cleanIp, null, null, null, false);
            }
            String isoCode = country.getIsoCode().toUpperCase(Locale.ROOT);
            String nameZh = country.getNames() != null ? country.getNames().get("zh-CN") : null;
            String nameEn = country.getName();
            if (nameZh == null || nameZh.isBlank()) {
                nameZh = nameEn;
            }
            return new GeoIpInfo(cleanIp, isoCode, nameZh, nameEn, false);
        } catch (Exception e) {
            log.debug("GeoIP lookup failed for {}: {}", cleanIp, e.getMessage());
            return new GeoIpInfo(cleanIp, null, null, null, false);
        } finally {
            lock.readLock().unlock();
        }
    }

    public List<GeoIpInfo> lookupBatch(List<String> ips) {
        if (ips == null || ips.isEmpty()) {
            return List.of();
        }
        Set<String> seen = new LinkedHashSet<>();
        List<GeoIpInfo> result = new ArrayList<>();
        for (String raw : ips) {
            if (seen.size() >= 100) {
                break;
            }
            String normalized = normalizeIpString(raw);
            if (normalized != null && seen.add(normalized)) {
                GeoIpInfo info = lookup(normalized);
                if (info != null) {
                    result.add(info);
                }
            }
        }
        return result;
    }

    private boolean tryLoadFromPath(Path path, String sourceLabel) {
        try {
            byte[] bytes = Files.readAllBytes(path);
            loadFromBytes(bytes, sourceLabel);
            return true;
        } catch (Exception e) {
            log.warn("Failed to load GeoIP database from {}: {}", path, e.getMessage());
            return false;
        }
    }

    private void loadFromBytes(byte[] bytes, String sourceLabel) throws IOException {
        DatabaseReader candidate = new DatabaseReader.Builder(new ByteArrayInputStream(bytes))
                .withCache(new CHMCache())
                .build();
        GeoIpDbStatus status = buildStatus(candidate, sourceLabel, (long) bytes.length);
        swapReader(candidate, status);
        log.info("Loaded offline GeoIP database [{}] type={} size={}KB",
                sourceLabel, status.databaseType(), bytes.length / 1024);
    }

    private void swapReader(DatabaseReader candidate, GeoIpDbStatus nextStatus) {
        DatabaseReader old;
        lock.writeLock().lock();
        try {
            old = this.reader;
            this.reader = candidate;
            this.dbStatus = nextStatus;
        } finally {
            lock.writeLock().unlock();
        }
        closeQuietly(old);
    }

    private GeoIpDbStatus buildStatus(DatabaseReader dbReader, String source, Long fileSizeBytes) {
        var meta = dbReader.getMetadata();
        Long buildEpoch = meta.getBuildDate() != null ? meta.getBuildDate().getTime() : null;
        return new GeoIpDbStatus(true, source, meta.getDatabaseType(), buildEpoch, fileSizeBytes);
    }

    private void closeQuietly(DatabaseReader r) {
        if (r != null) {
            try {
                r.close();
            } catch (IOException ignored) {
            }
        }
    }

    private String normalizeIpString(String rawIp) {
        if (rawIp == null) {
            return null;
        }
        String trimmed = rawIp.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        int slash = trimmed.indexOf('/');
        if (slash > 0) {
            trimmed = trimmed.substring(0, slash).trim();
        }
        if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length() > 2) {
            trimmed = trimmed.substring(1, trimmed.length() - 1);
        }
        int zoneIdx = trimmed.indexOf('%');
        if (zoneIdx > 0) {
            trimmed = trimmed.substring(0, zoneIdx);
        }
        return trimmed.isEmpty() ? null : trimmed;
    }

    private InetAddress parseNumericIp(String ip) {
        boolean looksIpv4 = IPV4_LITERAL.matcher(ip).matches();
        boolean looksIpv6 = ip.contains(":") && IPV6_CHARS.matcher(ip).matches();
        if (!looksIpv4 && !looksIpv6) {
            return null;
        }
        try {
            return InetAddress.getByName(ip);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private Country pickStandardIsoCountry(Country primary, Country registered) {
        if (isStandardIso2(primary)) {
            return primary;
        }
        if (isStandardIso2(registered)) {
            return registered;
        }
        return null;
    }

    private boolean isStandardIso2(Country country) {
        if (country == null || country.getIsoCode() == null) {
            return false;
        }
        String code = country.getIsoCode().trim();
        return code.length() == 2 && Character.isLetter(code.charAt(0)) && Character.isLetter(code.charAt(1));
    }

    private boolean isPrivateOrLoopback(InetAddress addr) {
        if (addr.isLoopbackAddress() || addr.isSiteLocalAddress() || addr.isLinkLocalAddress() || addr.isAnyLocalAddress()) {
            return true;
        }
        byte[] bytes = addr.getAddress();
        if (bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            // Carrier-grade NAT 100.64.0.0/10
            return b0 == 100 && b1 >= 64 && b1 <= 127;
        }
        if (bytes.length == 16) {
            // IPv6 Unique Local Address fc00::/7
            return (bytes[0] & 0xFE) == 0xFC;
        }
        return false;
    }

    public record GeoIpInfo(
            String ip,
            String countryCode,
            String countryNameZh,
            String countryNameEn,
            boolean isPrivate
    ) {
    }

    public record GeoIpDbStatus(
            boolean loaded,
            String source,
            String databaseType,
            Long buildEpochMillis,
            Long fileSizeBytes
    ) {
    }
}
