package com.cloudserver.manager.provider.ph24;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.provider.AddRuleCommand;
import com.cloudserver.manager.provider.CloudProviderSpi;
import com.cloudserver.manager.provider.NormalizedFirewallRule;
import com.cloudserver.manager.provider.PowerAction;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderType;
import com.cloudserver.manager.provider.RegionOption;
import com.cloudserver.manager.provider.RuleOperationResult;
import com.cloudserver.manager.provider.SyncedSecurityGroup;
import com.cloudserver.manager.provider.SyncedServer;
import com.cloudserver.manager.proxy.ProxyHttpClientFactory;
import com.cloudserver.manager.proxy.ProxyService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.stereotype.Component;
import reactor.netty.http.client.HttpClient;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class Ph24Provider implements CloudProviderSpi {

    private static final Pattern PROJECT_ID_EXTRACT_PATTERN = Pattern.compile("(prj_[A-Za-z0-9]+)");

    private static final String KIND_VPS = "ph24_vps";
    private static final String KIND_CLOUD_SERVER = "ph24_cloud";
    private static final String KIND_VPS_FW = "ph24_vps_fw";
    private static final String KIND_CLOUD_FW = "ph24_cloud_fw";

    private final ProxyService proxyService;
    private final ProxyHttpClientFactory clientFactory;
    private final CsmProperties properties;
    private final ObjectMapper objectMapper;

    public Ph24Provider(
            ProxyService proxyService,
            ProxyHttpClientFactory clientFactory,
            CsmProperties properties,
            ObjectMapper objectMapper
    ) {
        this.proxyService = proxyService;
        this.clientFactory = clientFactory;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    public ProviderType providerType() {
        return ProviderType.PH24;
    }

    @Override
    public String validateCredentials(ProviderContext ctx) {
        String projectId = requireProjectId(ctx);
        String encodedProject = enc(projectId);
        try {
            JsonNode root = requestJson(ctx, "GET", "/projects/" + encodedProject, null, false);
            String name = root.path("name").asText(projectId);
            return "Connected to ph24.io project: " + name + " (" + projectId + ")";
        } catch (BizException initialEx) {
            if (!isStatus403Or404(initialEx.getMessage())) {
                throw initialEx;
            }
            // Token may lack `project.view` ability while having `services.view` or `cloud.view`
            JsonNode vpsProbe = requestJson(ctx, "GET", "/projects/" + encodedProject + "/vps?limit=1", null, true);
            if (vpsProbe != null) {
                return "Connected to ph24.io project: " + projectId + " (VPS API)";
            }
            JsonNode cloudProbe = requestJson(ctx, "GET", "/projects/" + encodedProject + "/cloud/servers?limit=1", null, true);
            if (cloudProbe != null) {
                return "Connected to ph24.io project: " + projectId + " (Cloud API)";
            }
            if (initialEx.getMessage() != null && initialEx.getMessage().contains("(404)")) {
                throw new BizException(
                        ErrorCode.BAD_REQUEST,
                        initialEx.getMessage() + " — 请确认 Project ID 为 prj_... 格式且与该 API Token 所属项目一致，并确保 Token 已勾选 project.view / services.view / cloud.view 权限"
                );
            }
            throw initialEx;
        }
    }

    private static boolean isStatus403Or404(String msg) {
        return msg != null && (msg.contains("(403)") || msg.contains("(404)"));
    }

    @Override
    public List<RegionOption> listRegions(ProviderContext ctx) {
        return List.of(new RegionOption("fra", "Frankfurt (ph24.io)"));
    }

    @Override
    public SyncResult syncAll(ProviderContext ctx) {
        String projectId = requireProjectId(ctx);
        List<SyncedServer> allServers = new ArrayList<>();
        List<SyncedSecurityGroup> allGroups = new ArrayList<>();

        // 1. VPS Firewalls + VPS instances
        Map<String, Set<String>> vpsFwMap = new LinkedHashMap<>();
        List<JsonNode> vpsFwSummaries = fetchAllPages(ctx, "/projects/" + enc(projectId) + "/firewalls", true);
        for (JsonNode summary : vpsFwSummaries) {
            String fwId = summary.path("id").asText();
            if (fwId.isBlank()) continue;
            JsonNode detail = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/firewalls/" + enc(fwId), null, false);
            SyncedSecurityGroup sg = mapVpsFirewall(detail);
            allGroups.add(sg);
            for (String srvId : sg.boundServerIds()) {
                vpsFwMap.computeIfAbsent(srvId, k -> new LinkedHashSet<>()).add(fwId);
            }
        }

        List<JsonNode> vpsList = fetchAllPages(ctx, "/projects/" + enc(projectId) + "/vps", true);
        for (JsonNode vps : vpsList) {
            String id = vps.path("id").asText();
            allServers.add(mapVps(vps, new ArrayList<>(vpsFwMap.getOrDefault(id, Set.of()))));
        }

        // 2. Cloud Firewalls + Cloud Servers (gracefully skip if Cloud is not enabled or token lacks scope)
        Map<String, Set<String>> cloudFwMap = new LinkedHashMap<>();
        List<JsonNode> cloudFwSummaries = fetchAllPages(ctx, "/projects/" + enc(projectId) + "/cloud/firewalls", true);
        for (JsonNode summary : cloudFwSummaries) {
            String fwId = summary.path("id").asText();
            if (fwId.isBlank()) continue;
            JsonNode detail = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/cloud/firewalls/" + enc(fwId), null, true);
            if (detail != null) {
                SyncedSecurityGroup sg = mapCloudFirewall(detail);
                allGroups.add(sg);
                for (String srvId : sg.boundServerIds()) {
                    cloudFwMap.computeIfAbsent(srvId, k -> new LinkedHashSet<>()).add(fwId);
                }
            }
        }

        List<JsonNode> cloudServers = fetchAllPages(ctx, "/projects/" + enc(projectId) + "/cloud/servers", true);
        for (JsonNode srv : cloudServers) {
            String id = srv.path("id").asText();
            allServers.add(mapCloudServer(srv, new ArrayList<>(cloudFwMap.getOrDefault(id, Set.of()))));
        }

        return new SyncResult(allServers, allGroups);
    }

    @Override
    public void executePowerAction(ProviderContext ctx, String resourceKind, String remoteId, String region, PowerAction action) {
        String projectId = requireProjectId(ctx);
        if (KIND_CLOUD_SERVER.equals(resourceKind)) {
            String ph24Action = switch (action) {
                case START -> "start";
                case STOP, FORCE_STOP -> "stop";
                case REBOOT -> "reboot";
            };
            requestJson(
                    ctx,
                    "POST",
                    "/projects/" + enc(projectId) + "/cloud/servers/" + enc(remoteId) + "/actions/" + ph24Action,
                    null,
                    false
            );
            return;
        }

        String vpsAction = switch (action) {
            case START -> "start";
            case STOP -> "shutdown";
            case FORCE_STOP -> "stop";
            case REBOOT -> "reboot";
        };
        requestJson(
                ctx,
                "POST",
                "/projects/" + enc(projectId) + "/vps/" + enc(remoteId) + "/power",
                Map.of("action", vpsAction),
                false
        );
    }

    @Override
    public SyncedServer refreshServer(ProviderContext ctx, String resourceKind, String remoteId, String region) {
        String projectId = requireProjectId(ctx);
        if (KIND_CLOUD_SERVER.equals(resourceKind)) {
            JsonNode node = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/cloud/servers/" + enc(remoteId), null, false);
            List<String> fwIds = extractFirewallIdsFromServerSubresource(ctx, projectId, "/cloud/servers/" + enc(remoteId) + "/firewalls");
            return mapCloudServer(node, fwIds);
        }
        JsonNode node = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/vps/" + enc(remoteId), null, false);
        List<String> fwIds = extractFirewallIdsFromServerSubresource(ctx, projectId, "/vps/" + enc(remoteId) + "/firewalls");
        return mapVps(node, fwIds);
    }

    @Override
    public SyncedSecurityGroup refreshSecurityGroup(ProviderContext ctx, String resourceKind, String remoteId, String region) {
        String projectId = requireProjectId(ctx);
        if (KIND_CLOUD_FW.equals(resourceKind)) {
            JsonNode detail = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/cloud/firewalls/" + enc(remoteId), null, false);
            return mapCloudFirewall(detail);
        }
        JsonNode detail = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/firewalls/" + enc(remoteId), null, false);
        return mapVpsFirewall(detail);
    }

    @Override
    public RuleOperationResult addRules(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            List<AddRuleCommand> commands
    ) {
        String projectId = requireProjectId(ctx);
        if (KIND_CLOUD_FW.equals(resourceKind)) {
            for (AddRuleCommand cmd : commands) {
                Map<String, Object> body = buildCloudFirewallRuleBody(cmd);
                requestJsonWithIdempotency(
                        ctx,
                        "POST",
                        "/projects/" + enc(projectId) + "/cloud/firewalls/" + enc(remoteGroupId) + "/rules",
                        body
                );
            }
            return new RuleOperationResult(refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region), List.of());
        }

        // ph24_vps_fw: GET -> append rules -> PUT
        JsonNode current = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/firewalls/" + enc(remoteGroupId), null, false);
        ObjectNode putBody = buildBaseVpsFirewallPutBody(current);

        for (AddRuleCommand cmd : commands) {
            String dir = "outbound".equalsIgnoreCase(cmd.direction()) ? "outbound" : "inbound";
            ArrayNode rulesArr = (ArrayNode) putBody.withObject(dir).withArray("rules");
            rulesArr.add(toVpsFirewallRuleNode(cmd));
        }

        JsonNode resp = requestJson(ctx, "PUT", "/projects/" + enc(projectId) + "/firewalls/" + enc(remoteGroupId), putBody, false);
        SyncedSecurityGroup refreshed = resp.has("firewall")
                ? mapVpsFirewall(resp.get("firewall"), remoteGroupId)
                : refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region);
        List<String> warnings = extractLockoutWarnings(resp);
        return new RuleOperationResult(refreshed, warnings);
    }

    @Override
    public RuleOperationResult updateRule(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String ruleId,
            AddRuleCommand command
    ) {
        String projectId = requireProjectId(ctx);
        if (KIND_CLOUD_FW.equals(resourceKind)) {
            Map<String, Object> body = buildCloudFirewallRuleBody(command);
            requestJsonWithIdempotency(
                    ctx,
                    "PUT",
                    "/projects/" + enc(projectId) + "/cloud/firewalls/" + enc(remoteGroupId) + "/rules/" + enc(ruleId),
                    body
            );
            return new RuleOperationResult(refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region), List.of());
        }

        // ruleId format: vps:<direction>:<index>
        String[] parts = ruleId != null ? ruleId.split(":") : new String[0];
        if (parts.length != 3 || !"vps".equals(parts[0])) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid ph24 VPS firewall rule id: " + ruleId);
        }
        String targetDir = "outbound".equalsIgnoreCase(parts[1]) ? "outbound" : "inbound";
        int index;
        try {
            index = Integer.parseInt(parts[2]);
        } catch (NumberFormatException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid rule index in id: " + ruleId);
        }

        JsonNode current = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/firewalls/" + enc(remoteGroupId), null, false);
        ObjectNode putBody = buildBaseVpsFirewallPutBody(current);
        ArrayNode rulesArr = (ArrayNode) putBody.withObject(targetDir).withArray("rules");
        if (index < 0 || index >= rulesArr.size()) {
            throw new BizException(ErrorCode.NOT_FOUND, "Rule index out of bounds, please refresh the firewall");
        }
        rulesArr.set(index, toVpsFirewallRuleNode(command));

        JsonNode resp = requestJson(ctx, "PUT", "/projects/" + enc(projectId) + "/firewalls/" + enc(remoteGroupId), putBody, false);
        SyncedSecurityGroup refreshed = resp.has("firewall")
                ? mapVpsFirewall(resp.get("firewall"), remoteGroupId)
                : refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region);
        List<String> warnings = extractLockoutWarnings(resp);
        return new RuleOperationResult(refreshed, warnings);
    }

    @Override
    public RuleOperationResult deleteRule(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String direction,
            String ruleId
    ) {
        String projectId = requireProjectId(ctx);
        if (KIND_CLOUD_FW.equals(resourceKind)) {
            requestJsonWithIdempotency(
                    ctx,
                    "DELETE",
                    "/projects/" + enc(projectId) + "/cloud/firewalls/" + enc(remoteGroupId) + "/rules/" + enc(ruleId),
                    null
            );
            return new RuleOperationResult(refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region), List.of());
        }

        // ruleId format: vps:<direction>:<index>
        String[] parts = ruleId != null ? ruleId.split(":") : new String[0];
        if (parts.length != 3 || !"vps".equals(parts[0])) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid ph24 VPS firewall rule id: " + ruleId);
        }
        String targetDir = "outbound".equalsIgnoreCase(parts[1]) ? "outbound" : "inbound";
        int index;
        try {
            index = Integer.parseInt(parts[2]);
        } catch (NumberFormatException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid rule index in id: " + ruleId);
        }

        JsonNode current = requestJson(ctx, "GET", "/projects/" + enc(projectId) + "/firewalls/" + enc(remoteGroupId), null, false);
        ObjectNode putBody = buildBaseVpsFirewallPutBody(current);
        ArrayNode rulesArr = (ArrayNode) putBody.withObject(targetDir).withArray("rules");
        if (index < 0 || index >= rulesArr.size()) {
            throw new BizException(ErrorCode.NOT_FOUND, "Rule index out of bounds, please refresh the firewall");
        }
        rulesArr.remove(index);

        JsonNode resp = requestJson(ctx, "PUT", "/projects/" + enc(projectId) + "/firewalls/" + enc(remoteGroupId), putBody, false);
        SyncedSecurityGroup refreshed = resp.has("firewall")
                ? mapVpsFirewall(resp.get("firewall"), remoteGroupId)
                : refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region);
        List<String> warnings = extractLockoutWarnings(resp);
        return new RuleOperationResult(refreshed, warnings);
    }

    private List<String> extractFirewallIdsFromServerSubresource(ProviderContext ctx, String projectId, String subPath) {
        JsonNode node = requestJson(ctx, "GET", "/projects/" + enc(projectId) + subPath, null, true);
        if (node == null) return List.of();
        List<String> ids = new ArrayList<>();
        JsonNode arr = node.isArray() ? node : node.path("data");
        if (!arr.isArray()) {
            arr = node.path("firewalls");
        }
        if (arr.isArray()) {
            for (JsonNode item : arr) {
                String id = item.path("id").asText();
                if (!id.isBlank()) ids.add(id);
            }
        }
        return ids;
    }

    private ObjectNode buildBaseVpsFirewallPutBody(JsonNode current) {
        ObjectNode body = objectMapper.createObjectNode();
        body.put("name", current.path("name").asText("firewall"));
        if (current.has("description") && !current.get("description").isNull()) {
            body.put("description", current.get("description").asText());
        } else {
            body.put("description", "");
        }
        body.set("inbound", copyDirectionNode(current.path("inbound"), "drop"));
        body.set("outbound", copyDirectionNode(current.path("outbound"), "allow"));
        return body;
    }

    private ObjectNode copyDirectionNode(JsonNode dirNode, String defaultPolicy) {
        ObjectNode out = objectMapper.createObjectNode();
        out.put("policy", dirNode.path("policy").asText(defaultPolicy));
        ArrayNode outRules = objectMapper.createArrayNode();
        JsonNode inRules = dirNode.path("rules");
        if (inRules.isArray()) {
            for (JsonNode r : inRules) {
                ObjectNode rule = objectMapper.createObjectNode();
                rule.put("action", r.path("action").asText("allow"));
                rule.put("protocol", r.path("protocol").asText("tcp"));
                if (r.has("port") && !r.get("port").isNull() && !r.get("port").asText().isBlank()) {
                    rule.put("port", r.get("port").asText());
                } else {
                    rule.putNull("port");
                }
                ArrayNode addrs = objectMapper.createArrayNode();
                if (r.path("addresses").isArray()) {
                    for (JsonNode a : r.get("addresses")) {
                        addrs.add(a.asText());
                    }
                }
                if (addrs.isEmpty()) {
                    addrs.add("any");
                }
                rule.set("addresses", addrs);
                rule.put("description", r.path("description").asText(""));
                outRules.add(rule);
            }
        }
        out.set("rules", outRules);
        return out;
    }

    private ObjectNode toVpsFirewallRuleNode(AddRuleCommand cmd) {
        String protocol = normalizeVpsProtocol(cmd.protocol());
        String action = "drop".equalsIgnoreCase(cmd.action()) ? "drop" : "allow";

        ObjectNode rule = objectMapper.createObjectNode();
        rule.put("action", action);
        rule.put("protocol", protocol);
        if ("tcp".equals(protocol) || "udp".equals(protocol)) {
            String port = normalizeVpsPort(cmd.portRange());
            if (port != null) {
                rule.put("port", port);
            } else {
                rule.putNull("port");
            }
        } else {
            rule.putNull("port");
        }

        ArrayNode addrs = objectMapper.createArrayNode();
        String cidr = cmd.cidr() != null ? cmd.cidr().trim() : "";
        if (cidr.isEmpty() || "0.0.0.0/0".equals(cidr) || "::/0".equals(cidr) || "any".equalsIgnoreCase(cidr)) {
            addrs.add("any");
        } else {
            for (String part : cidr.split(",")) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty()) {
                    addrs.add(trimmed);
                }
            }
            if (addrs.isEmpty()) {
                addrs.add("any");
            }
        }
        rule.set("addresses", addrs);
        rule.put("description", cmd.description() != null ? cmd.description().trim() : "");
        return rule;
    }

    private Map<String, Object> buildCloudFirewallRuleBody(AddRuleCommand cmd) {
        String dir = "outbound".equalsIgnoreCase(cmd.direction()) ? "outbound" : "inbound";
        String cidr = cmd.cidr() != null ? cmd.cidr().trim() : "";
        boolean isV6 = cidr.contains(":");
        String ipVersion = isV6 ? "ipv6" : "ipv4";

        String protocol = cmd.protocol() != null ? cmd.protocol().trim().toLowerCase(Locale.ROOT) : "any";
        if ("all".equals(protocol)) {
            protocol = "any";
        } else if ("icmpv6".equals(protocol)) {
            protocol = "ipv6-icmp";
            ipVersion = "ipv6";
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("direction", dir);
        body.put("ip_version", ipVersion);
        body.put("protocol", protocol);

        if ("tcp".equals(protocol) || "udp".equals(protocol)) {
            String port = normalizeVpsPort(cmd.portRange());
            if (port != null) {
                if (port.contains("-")) {
                    String[] parts = port.split("-");
                    body.put("port_min", Integer.parseInt(parts[0]));
                    body.put("port_max", Integer.parseInt(parts[1]));
                } else {
                    int p = Integer.parseInt(port);
                    body.put("port_min", p);
                    body.put("port_max", p);
                }
            }
        }

        if (cidr.isEmpty() || "0.0.0.0/0".equals(cidr) || "::/0".equals(cidr) || "any".equalsIgnoreCase(cidr)) {
            body.put("remote_cidr", "any");
        } else {
            body.put("remote_cidr", cidr);
        }
        if (cmd.description() != null && !cmd.description().isBlank()) {
            body.put("description", cmd.description().trim());
        }
        return body;
    }

    private String normalizeVpsProtocol(String raw) {
        if (raw == null || raw.isBlank()) return "all";
        String p = raw.trim().toLowerCase(Locale.ROOT);
        return switch (p) {
            case "tcp", "udp", "icmp", "icmpv6", "gre", "esp", "all" -> p;
            case "ipv6-icmp" -> "icmpv6";
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "Unsupported ph24 protocol: " + raw);
        };
    }

    private String normalizeVpsPort(String raw) {
        if (raw == null || raw.isBlank() || "all".equalsIgnoreCase(raw.trim()) || "-1/-1".equals(raw.trim())) {
            return null;
        }
        String trimmed = raw.trim().replace('/', '-');
        if (!trimmed.matches("^\\d{1,5}(?:-\\d{1,5})?$")) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid port range: " + raw);
        }
        return trimmed;
    }

    private List<String> extractLockoutWarnings(JsonNode resp) {
        List<String> warnings = new ArrayList<>();
        JsonNode lockout = resp.path("lockout");
        if (lockout.isArray()) {
            for (JsonNode item : lockout) {
                String msg = item.path("message").asText(item.toString());
                if (!msg.isBlank()) {
                    warnings.add(msg);
                }
            }
        }
        return warnings;
    }

    private SyncedServer mapVps(JsonNode vps, List<String> firewallIds) {
        String id = vps.path("id").asText();
        String hostname = textOrNull(vps, "hostname");
        String label = textOrNull(vps, "label");
        String name = (label != null && !label.isBlank()) ? label : (hostname != null ? hostname : id);

        Map<String, Object> ext = new LinkedHashMap<>();
        ext.put("subscriptionId", textOrNull(vps, "subscription_id"));
        ext.put("uplinkMbit", vps.path("uplink_mbit").isNumber() ? vps.get("uplink_mbit").asInt() : null);
        ext.put("suspended", vps.path("suspended").asBoolean(false));

        return new SyncedServer(
                KIND_VPS,
                id,
                name,
                hostname,
                vps.path("state").asText("unknown").toLowerCase(Locale.ROOT),
                textOrNull(vps, "location_id"),
                vps.path("cores").isNumber() ? vps.get("cores").asInt() : null,
                vps.path("memory_mib").isNumber() ? vps.get("memory_mib").asInt() : null,
                vps.path("disk_gib").isNumber() ? vps.get("disk_gib").asInt() : null,
                textOrNull(vps, "os"),
                textOrNull(vps, "ipv4"),
                textOrNull(vps, "ipv6"),
                null,
                firewallIds,
                ext
        );
    }

    private SyncedServer mapCloudServer(JsonNode srv, List<String> firewallIds) {
        String id = srv.path("id").asText();
        String name = textOrNull(srv, "name");
        String ipv4Public = null;
        String ipv6Public = null;
        String ipv4Private = null;

        JsonNode addresses = srv.path("addresses");
        if (addresses.isArray()) {
            for (JsonNode addr : addresses) {
                String ip = textOrNull(addr, "address");
                int version = addr.path("version").asInt(4);
                String type = addr.path("type").asText("");
                String network = addr.path("network").asText("");
                boolean isExternal = "floating".equalsIgnoreCase(type) || "external".equalsIgnoreCase(network);
                if (ip == null) continue;

                if (version == 6 && isExternal && ipv6Public == null) {
                    ipv6Public = ip;
                } else if (version == 4 && isExternal && ipv4Public == null) {
                    ipv4Public = ip;
                } else if (version == 4 && !isExternal && ipv4Private == null) {
                    ipv4Private = ip;
                }
            }
        }

        Map<String, Object> ext = new LinkedHashMap<>();
        ext.put("flavorName", textOrNull(srv, "flavor_name"));
        ext.put("availabilityZone", textOrNull(srv, "availability_zone"));
        ext.put("loginUser", textOrNull(srv, "login_user"));

        return new SyncedServer(
                KIND_CLOUD_SERVER,
                id,
                name != null ? name : id,
                name,
                srv.path("state").asText("unknown").toLowerCase(Locale.ROOT),
                textOrNull(srv, "location_id"),
                null,
                null,
                srv.path("boot_volume_gb").isNumber() ? srv.get("boot_volume_gb").asInt() : null,
                textOrNull(srv, "image_name"),
                ipv4Public,
                ipv6Public,
                ipv4Private,
                firewallIds,
                ext
        );
    }

    private SyncedSecurityGroup mapVpsFirewall(JsonNode fw) {
        return mapVpsFirewall(fw, null);
    }

    private SyncedSecurityGroup mapVpsFirewall(JsonNode fw, String fallbackId) {
        String id = fw.path("id").asText();
        if (id.isBlank() && fallbackId != null) {
            id = fallbackId;
        }
        String name = fw.path("name").asText(id);
        String desc = fw.path("description").asText("");
        String inPolicy = fw.path("inbound").path("policy").asText("drop");
        String outPolicy = fw.path("outbound").path("policy").asText("allow");

        List<NormalizedFirewallRule> rules = new ArrayList<>();
        collectVpsRules(fw.path("inbound").path("rules"), "inbound", rules);
        collectVpsRules(fw.path("outbound").path("rules"), "outbound", rules);

        List<String> boundServers = new ArrayList<>();
        JsonNode srvs = fw.path("servers");
        if (srvs.isArray()) {
            for (JsonNode s : srvs) {
                String srvId = textOrNull(s, "id");
                if (srvId != null) boundServers.add(srvId);
            }
        }

        return new SyncedSecurityGroup(
                KIND_VPS_FW,
                id,
                name,
                "fra",
                desc,
                inPolicy,
                outPolicy,
                rules,
                boundServers
        );
    }

    private void collectVpsRules(JsonNode rulesArr, String direction, List<NormalizedFirewallRule> out) {
        if (!rulesArr.isArray()) return;
        for (int i = 0; i < rulesArr.size(); i++) {
            JsonNode r = rulesArr.get(i);
            List<String> addrs = new ArrayList<>();
            if (r.path("addresses").isArray()) {
                for (JsonNode a : r.get("addresses")) {
                    addrs.add(a.asText());
                }
            }
            String cidr = addrs.isEmpty() ? "any" : String.join(", ", addrs);
            String ipVersion = cidr.contains(":") ? "ipv6" : "ipv4";
            String port = textOrNull(r, "port");
            out.add(new NormalizedFirewallRule(
                    "vps:" + direction + ":" + i,
                    direction,
                    r.path("action").asText("allow"),
                    ipVersion,
                    r.path("protocol").asText("tcp"),
                    port != null ? port : "all",
                    cidr,
                    null,
                    i + 1,
                    textOrNull(r, "description")
            ));
        }
    }

    private SyncedSecurityGroup mapCloudFirewall(JsonNode fw) {
        String id = fw.path("id").asText();
        String name = fw.path("name").asText(id);
        String desc = fw.path("description").asText("");

        List<NormalizedFirewallRule> rules = new ArrayList<>();
        JsonNode rulesArr = fw.path("rules");
        if (rulesArr.isArray()) {
            for (JsonNode r : rulesArr) {
                String portMin = r.hasNonNull("port_min") ? r.get("port_min").asText() : null;
                String portMax = r.hasNonNull("port_max") ? r.get("port_max").asText() : null;
                String portRange = "all";
                if (portMin != null) {
                    portRange = (portMax != null && !portMax.equals(portMin)) ? portMin + "-" + portMax : portMin;
                }
                String remoteFw = r.path("remote_firewall").isObject() ? textOrNull(r.path("remote_firewall"), "id") : null;
                rules.add(new NormalizedFirewallRule(
                        r.path("id").asText(),
                        r.path("direction").asText("inbound"),
                        "allow",
                        r.path("ip_version").asText("ipv4"),
                        r.path("protocol").asText("tcp"),
                        portRange,
                        textOrNull(r, "remote_cidr"),
                        remoteFw,
                        null,
                        textOrNull(r, "description")
                ));
            }
        }

        List<String> boundServers = new ArrayList<>();
        JsonNode srvs = fw.path("servers");
        if (srvs.isArray()) {
            for (JsonNode s : srvs) {
                String srvId = textOrNull(s, "id");
                if (srvId != null) boundServers.add(srvId);
            }
        }

        return new SyncedSecurityGroup(
                KIND_CLOUD_FW,
                id,
                name,
                "fra",
                desc,
                "drop",
                "allow",
                rules,
                boundServers
        );
    }

    private List<JsonNode> fetchAllPages(ProviderContext ctx, String path, boolean allowNotFoundOrForbidden) {
        List<JsonNode> items = new ArrayList<>();
        String cursor = null;
        int guard = 0;
        while (guard++ < 50) {
            StringBuilder url = new StringBuilder(path);
            url.append(path.contains("?") ? "&" : "?").append("limit=100");
            if (cursor != null && !cursor.isBlank()) {
                url.append("&cursor=").append(enc(cursor));
            }
            JsonNode page = requestJson(ctx, "GET", url.toString(), null, allowNotFoundOrForbidden);
            if (page == null) {
                break;
            }
            JsonNode data = page.path("data");
            if (data.isArray()) {
                for (JsonNode item : data) {
                    items.add(item);
                }
            }
            JsonNode meta = page.path("meta");
            if (!meta.path("has_more").asBoolean(false)) {
                break;
            }
            cursor = textOrNull(meta, "next_cursor");
            if (cursor == null || cursor.isBlank()) {
                break;
            }
        }
        return items;
    }

    private JsonNode requestJsonWithIdempotency(ProviderContext ctx, String method, String path, Object bodyObj) {
        return executeHttp(ctx, method, path, bodyObj, false, UUID.randomUUID().toString());
    }

    private JsonNode requestJson(ProviderContext ctx, String method, String path, Object bodyObj, boolean allowNotFoundOrForbidden) {
        return executeHttp(ctx, method, path, bodyObj, allowNotFoundOrForbidden, null);
    }

    private JsonNode executeHttp(
            ProviderContext ctx,
            String method,
            String path,
            Object bodyObj,
            boolean allowNotFoundOrForbidden,
            String idempotencyKey
    ) {
        String apiToken = ctx.credential("apiToken");
        if (apiToken == null || apiToken.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "ph24 API Token is required");
        }

        String baseUrl = properties.getProviders().getPh24BaseUrl();
        if (baseUrl.endsWith("/")) {
            baseUrl = baseUrl.substring(0, baseUrl.length() - 1);
        }
        String fullUrl = baseUrl + path;

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer " + apiToken.trim());
        headers.put("Accept", "application/json, application/problem+json");
        if (idempotencyKey != null) {
            headers.put("Idempotency-Key", idempotencyKey);
        }

        byte[] bodyBytes = null;
        if (bodyObj != null) {
            headers.put("Content-Type", "application/json");
            try {
                bodyBytes = (bodyObj instanceof JsonNode jn)
                        ? objectMapper.writeValueAsBytes(jn)
                        : objectMapper.writeValueAsBytes(bodyObj);
            } catch (Exception e) {
                throw new BizException(ErrorCode.INTERNAL_ERROR, "Failed to serialize ph24 request");
            }
        }

        HttpClient client = proxyService.getHttpClient(ctx.proxyId());
        ProxyHttpClientFactory.ProxyHttpResponse resp;
        try {
            resp = clientFactory.execute(client, method, fullUrl, headers, bodyBytes);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "ph24.io request failed: " + e.getMessage());
        }

        if (allowNotFoundOrForbidden && (resp.statusCode() == 403 || resp.statusCode() == 404)) {
            return null;
        }

        String respStr = resp.bodyString();
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new BizException(ErrorCode.BAD_REQUEST, extractRfc9457Error(resp.statusCode(), respStr));
        }

        if (respStr == null || respStr.isBlank()) {
            return objectMapper.createObjectNode();
        }
        try {
            return objectMapper.readTree(respStr);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid JSON from ph24.io");
        }
    }

    private String extractRfc9457Error(int status, String body) {
        if (body != null && !body.isBlank()) {
            try {
                JsonNode node = objectMapper.readTree(body);
                String title = textOrNull(node, "title");
                String detail = textOrNull(node, "detail");
                String typeUri = textOrNull(node, "type");
                String slug = extractProblemSlug(typeUri);

                StringBuilder msg = new StringBuilder("ph24 API (").append(status).append("): ");
                if (detail != null && title != null) {
                    msg.append(title).append(" - ").append(detail);
                } else if (detail != null) {
                    msg.append(detail);
                } else if (title != null) {
                    msg.append(title);
                } else {
                    msg.append("HTTP ").append(status);
                }
                if (slug != null && !isRedundantSlug(slug, title)) {
                    msg.append(" [").append(slug).append("]");
                }
                return msg.toString();
            } catch (Exception ignored) {
            }
        }
        return "ph24 API returned HTTP " + status;
    }

    private static String extractProblemSlug(String typeUri) {
        if (typeUri == null || typeUri.isBlank()) return null;
        int idx = typeUri.lastIndexOf('/');
        String slug = idx >= 0 && idx + 1 < typeUri.length() ? typeUri.substring(idx + 1).trim() : null;
        return (slug == null || slug.isEmpty()) ? null : slug;
    }

    private static boolean isRedundantSlug(String slug, String title) {
        if ("not-found".equalsIgnoreCase(slug) && title != null && title.toLowerCase(Locale.ROOT).contains("not found")) {
            return true;
        }
        return title != null && title.toLowerCase(Locale.ROOT).replace(' ', '-').contains(slug.toLowerCase(Locale.ROOT));
    }

    private String requireProjectId(ProviderContext ctx) {
        String raw = ctx.scopeString("projectId");
        if (raw == null || raw.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "ph24 Project ID (prj_...) is required");
        }
        String trimmed = raw.trim();
        if (trimmed.contains("/projects/")) {
            Matcher matcher = PROJECT_ID_EXTRACT_PATTERN.matcher(trimmed);
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        return trimmed;
    }

    private String textOrNull(JsonNode node, String field) {
        if (node == null || !node.hasNonNull(field)) return null;
        String v = node.get(field).asText();
        return v.isBlank() ? null : v;
    }

    private String enc(String val) {
        return URLEncoder.encode(val, StandardCharsets.UTF_8);
    }
}
