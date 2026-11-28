package com.cloudserver.manager.network;

import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.auth.AuthenticatedUser;
import com.cloudserver.manager.common.ApiResponse;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ClientIpResolver;
import com.cloudserver.manager.common.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/network")
public class NetworkController {

    private final GeoIpService geoIpService;
    private final AuditService auditService;

    public NetworkController(GeoIpService geoIpService, AuditService auditService) {
        this.geoIpService = geoIpService;
        this.auditService = auditService;
    }

    @GetMapping("/caller-ip")
    public ApiResponse<GeoIpService.GeoIpInfo> getCallerIp(HttpServletRequest request) {
        String ip = ClientIpResolver.resolve(request);
        GeoIpService.GeoIpInfo info = geoIpService.lookup(ip);
        return ApiResponse.ok(info != null ? info : new GeoIpService.GeoIpInfo(ip, null, null, null, false));
    }

    @PostMapping("/ip-geo")
    public ApiResponse<List<GeoIpService.GeoIpInfo>> lookupBatch(@Valid @RequestBody IpGeoBatchRequest request) {
        return ApiResponse.ok(geoIpService.lookupBatch(request.ips()));
    }

    @GetMapping("/geoip/status")
    public ApiResponse<GeoIpService.GeoIpDbStatus> getGeoIpStatus() {
        return ApiResponse.ok(geoIpService.getDatabaseStatus());
    }

    @PostMapping(value = "/geoip/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ApiResponse<GeoIpService.GeoIpDbStatus> uploadGeoIpDatabase(
            @AuthenticationPrincipal AuthenticatedUser authUser,
            @RequestParam("file") MultipartFile file,
            HttpServletRequest httpRequest
    ) {
        if (file == null || file.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Please select a .mmdb file");
        }
        try {
            GeoIpService.GeoIpDbStatus status = geoIpService.replaceDatabase(file.getBytes());
            auditService.record(
                    authUser.userId(),
                    "network.geoip.updated",
                    "geoip",
                    "country",
                    ClientIpResolver.resolve(httpRequest),
                    Map.of(
                            "filename", file.getOriginalFilename() != null ? file.getOriginalFilename() : "geoip.mmdb",
                            "sizeBytes", file.getSize()
                    )
            );
            return ApiResponse.ok(status);
        } catch (IOException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to read uploaded file");
        }
    }

    public record IpGeoBatchRequest(
            @NotEmpty(message = "IP list must not be empty")
            @Size(max = 100, message = "At most 100 IPs per request")
            List<String> ips
    ) {
    }
}
