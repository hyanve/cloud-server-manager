package com.cloudserver.manager.provider.gcp;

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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.netty.http.client.HttpClient;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class GcpComputeProvider implements CloudProviderSpi {

    private static final Logger log = LoggerFactory.getLogger(GcpComputeProvider.class);

    public static final String KIND_GCE = "gcp_gce";
    public static final String KIND_NGFW_POLICY = "gcp_ngfw_policy";

    private static final int NGFW_SYSTEM_RULE_MIN_PRIORITY = 2147483644;
    private static final int NGFW_MAX_USER_PRIORITY = 2147483643;
    private static final int DEFAULT_NGFW_PRIORITY = 1000;
    private static final long OPERATION_POLL_INTERVAL_MS = 500L;

    private static final Pattern CUSTOM_MACHINE_PATTERN =
            Pattern.compile("(?:[a-z0-9]+-)?custom-(\\d+)-(\\d+)(?:-ext)?");

    private final GcpAuthClient authClient;
    private final ProxyService proxyService;
    private final ProxyHttpClientFactory clientFactory;
    private final CsmProperties properties;
    private final ObjectMapper objectMapper;
    private final Map<String, MachineSpec> machineSpecCache = new ConcurrentHashMap<>();

    public GcpComputeProvider(
            GcpAuthClient authClient,
            ProxyService proxyService,
            ProxyHttpClientFactory clientFactory,
            CsmProperties properties,
            ObjectMapper objectMapper
    ) {
        this.authClient = authClient;
        this.proxyService = proxyService;
        this.clientFactory = clientFactory;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    public ProviderType providerType() {
        return ProviderType.GCP;
    }

    @Override
    public String validateCredentials(ProviderContext ctx) {
        String projectId = requireProjectId(ctx);
        String encodedProject = enc(projectId);
        log.info("Validating GCP credentials for project={}, proxyId={}", projectId, ctx.proxyId());
        try {
            requestJson(ctx, "GET", "/projects/" + encodedProject, null, false);
            return "Connected to Google Cloud project: " + projectId;
        } catch (BizException initialEx) {
            if (!isStatus403(initialEx.getMessage())) {
                throw initialEx;
            }
            // Service account may have instance/security roles without compute.projects.get
            JsonNode instancesProbe = requestJson(
                    ctx,
                    "GET",
                    "/projects/" + encodedProject + "/aggregated/instances?maxResults=1",
                    null,
                    true
            );
            if (instancesProbe != null) {
                return "Connected to Google Cloud project: " + projectId + " (Compute Engine API)";
            }
            JsonNode ngfwProbe = requestJson(
                    ctx,
                    "GET",
                    "/projects/" + encodedProject + "/aggregated/firewallPolicies?maxResults=1",
                    null,
                    true
            );
            if (ngfwProbe != null) {
                return "Connected to Google Cloud project: " + projectId + " (Cloud NGFW API)";
            }
            JsonNode globalNgfwProbe = requestJson(
                    ctx,
                    "GET",
                    "/projects/" + encodedProject + "/global/firewallPolicies?maxResults=1",
                    null,
                    true
            );
            if (globalNgfwProbe != null) {
                return "Connected to Google Cloud project: " + projectId + " (Cloud NGFW Global API)";
            }
            throw new BizException(
                    ErrorCode.BAD_REQUEST,
                    initialEx.getMessage() + " — 请确认项目已启用 compute.googleapis.com，且服务账号已授予 Compute Instance Admin (v1) / Compute Security Admin 角色"
            );
        }
    }

    @Override
    public List<RegionOption> listRegions(ProviderContext ctx) {
        String projectId = requireProjectId(ctx);
        List<JsonNode> regionItems = fetchListPages(ctx, "/projects/" + enc(projectId) + "/regions", "items", false);
        List<RegionOption> out = new ArrayList<>();
        for (JsonNode r : regionItems) {
            String name = textOrNull(r, "name");
            if (name != null) {
                out.add(new RegionOption(name, name));
            }
        }
        return out;
    }

    @Override
    public SyncResult syncAll(ProviderContext ctx) {
        long startMs = System.currentTimeMillis();
        String projectId = requireProjectId(ctx);
        String encodedProject = enc(projectId);
        log.info("Starting GCP sync: project={}, proxyId={}", projectId, ctx.proxyId());

        List<SyncedServer> rawServers = new ArrayList<>();
        Map<String, Set<String>> vpcToServers = new LinkedHashMap<>();

        // 1. Aggregate GCE instances across all zones
        List<JsonNode> instancePages = fetchAggregatedPages(ctx, "/projects/" + encodedProject + "/aggregated/instances", false);
        for (JsonNode page : instancePages) {
            JsonNode items = page.path("items");
            if (!items.isObject()) {
                continue;
            }
            Iterator<Map.Entry<String, JsonNode>> fields = items.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                String scopeKey = entry.getKey();
                JsonNode instances = entry.getValue().path("instances");
                if (!instances.isArray()) {
                    continue;
                }
                String fallbackZone = scopeKey.startsWith("zones/")
                        ? scopeKey.substring("zones/".length())
                        : scopeKey;
                for (JsonNode inst : instances) {
                    SyncedServer server = mapInstance(ctx, projectId, inst, fallbackZone, List.of());
                    rawServers.add(server);

                    for (String vpc : extractInstanceVpcNames(inst)) {
                        vpcToServers.computeIfAbsent(vpc, k -> new LinkedHashSet<>()).add(server.remoteId());
                    }
                }
            }
        }
        log.info("GCP instances fetched: project={}, count={}, vpcs={}", projectId, rawServers.size(), vpcToServers.keySet());

        // 2. Aggregate Cloud NGFW network firewall policies (global + regional)
        List<SyncedSecurityGroup> groups = new ArrayList<>();
        Map<String, Set<String>> serverToPolicies = new LinkedHashMap<>();

        List<PolicyEntry> policyEntries = fetchAllPolicyEntries(ctx, projectId, true);
        for (PolicyEntry entry : policyEntries) {
            String policyRegion = entry.region();
            JsonNode policy = entry.policyNode();
            String policyName = textOrNull(policy, "name");
            if (policyName == null) {
                continue;
            }
            String policyRemoteId = policyRegion + "/" + policyName;
            Set<String> boundServers = resolvePolicyBoundServers(policy, vpcToServers);
            for (String srvRemoteId : boundServers) {
                serverToPolicies.computeIfAbsent(srvRemoteId, k -> new LinkedHashSet<>()).add(policyRemoteId);
            }
            SyncedSecurityGroup sg = mapNgfwPolicy(policy, policyRegion, new ArrayList<>(boundServers));
            groups.add(sg);
            log.info("GCP NGFW policy synced: project={}, remoteId={}, rules={}, boundServers={}",
                    projectId, policyRemoteId, sg.rules().size(), sg.boundServerIds().size());
        }

        List<SyncedServer> finalServers = new ArrayList<>(rawServers.size());
        for (SyncedServer s : rawServers) {
            List<String> policyIds = new ArrayList<>(serverToPolicies.getOrDefault(s.remoteId(), Set.of()));
            finalServers.add(new SyncedServer(
                    s.resourceKind(),
                    s.remoteId(),
                    s.name(),
                    s.hostname(),
                    s.status(),
                    s.region(),
                    s.cpuCores(),
                    s.memoryMib(),
                    s.diskGib(),
                    s.osName(),
                    s.ipv4Public(),
                    s.ipv6Public(),
                    s.ipv4Private(),
                    policyIds,
                    s.ext()
            ));
        }

        log.info("Completed GCP sync: project={}, servers={}, ngfwPolicies={}, elapsedMs={}",
                projectId, finalServers.size(), groups.size(), System.currentTimeMillis() - startMs);
        return new SyncResult(finalServers, groups);
    }

    @Override
    public void executePowerAction(ProviderContext ctx, String resourceKind, String remoteId, String region, PowerAction action) {
        String projectId = requireProjectId(ctx);
        ZoneAndName target = parseZoneAndName(remoteId, region);
        String gcpAction = switch (action) {
            case START -> "start";
            case STOP, FORCE_STOP -> "stop";
            case REBOOT -> "reset";
        };
        log.info("Executing GCP power action: project={}, zone={}, instance={}, action={}",
                projectId, target.zone(), target.name(), gcpAction);
        String path = "/projects/" + enc(projectId)
                + "/zones/" + enc(target.zone())
                + "/instances/" + enc(target.name())
                + "/" + gcpAction;
        requestJson(ctx, "POST", path, null, false);
    }

    @Override
    public SyncedServer refreshServer(ProviderContext ctx, String resourceKind, String remoteId, String region) {
        String projectId = requireProjectId(ctx);
        ZoneAndName target = parseZoneAndName(remoteId, region);
        String path = "/projects/" + enc(projectId)
                + "/zones/" + enc(target.zone())
                + "/instances/" + enc(target.name());
        JsonNode inst = requestJson(ctx, "GET", path, null, false);

        List<String> vpcs = extractInstanceVpcNames(inst);
        List<String> attachedPolicyIds = findPoliciesForVpcs(ctx, projectId, vpcs);
        return mapInstance(ctx, projectId, inst, target.zone(), attachedPolicyIds);
    }

    @Override
    public SyncedSecurityGroup refreshSecurityGroup(ProviderContext ctx, String resourceKind, String remoteId, String region) {
        String projectId = requireProjectId(ctx);
        PolicyRef ref = parsePolicyRef(remoteId, region);
        log.info("Refreshing GCP NGFW policy: project={}, scope={}, policy={}", projectId, ref.region(), ref.name());
        JsonNode detail = requestJson(ctx, "GET", policyBasePath(projectId, ref), null, false);
        return mapNgfwPolicy(detail, ref.region(), List.of());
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
        PolicyRef ref = parsePolicyRef(remoteGroupId, region);
        String basePath = policyBasePath(projectId, ref);
        log.info("Adding {} GCP NGFW rule(s): project={}, scope={}, policy={}",
                commands.size(), projectId, ref.region(), ref.name());

        JsonNode currentPolicy = requestJson(ctx, "GET", basePath, null, false);
        Set<Integer> usedPriorities = collectRulePriorities(currentPolicy);
        List<String> warnings = new ArrayList<>();

        for (AddRuleCommand cmd : commands) {
            int desired = cmd.priority() != null ? clampNgfwPriority(cmd.priority()) : DEFAULT_NGFW_PRIORITY;
            int assigned = allocateFreePriority(desired, usedPriorities);
            if (assigned != desired) {
                warnings.add("规则优先级 " + desired + " 已存在，已自动顺延为 " + assigned);
            }
            usedPriorities.add(assigned);

            ObjectNode ruleNode = buildNewRuleBody(cmd, assigned);
            JsonNode op = requestJson(ctx, "POST", basePath + "/addRule", ruleNode, false);
            pollOperation(ctx, projectId, op);
        }

        SyncedSecurityGroup refreshed = refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region);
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
        PolicyRef ref = parsePolicyRef(remoteGroupId, region);
        String basePath = policyBasePath(projectId, ref);
        int priority = parsePriorityRuleId(ruleId);
        if (priority >= NGFW_SYSTEM_RULE_MIN_PRIORITY) {
            throw new BizException(ErrorCode.BAD_REQUEST, "系统默认内置规则不支持编辑");
        }
        log.info("Updating GCP NGFW rule: project={}, scope={}, policy={}, priority={}",
                projectId, ref.region(), ref.name(), priority);

        JsonNode currentPolicy = requestJson(ctx, "GET", basePath, null, false);
        JsonNode existingRule = findRuleByPriority(currentPolicy, priority);
        if (existingRule == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "未找到优先级为 " + priority + " 的 NGFW 规则，请先刷新");
        }

        String existingDirection = existingRule.path("direction").asText("INGRESS").toUpperCase(Locale.ROOT);
        ObjectNode existingMatch = existingRule.path("match").isObject()
                ? (ObjectNode) existingRule.path("match").deepCopy()
                : objectMapper.createObjectNode();

        ObjectNode updatedMatch = buildMatchNode(
                existingDirection,
                command.protocol(),
                command.portRange(),
                command.cidr(),
                existingMatch
        );

        ObjectNode patchBody = objectMapper.createObjectNode();
        patchBody.put("action", toGcpNgfwAction(command.action()));
        patchBody.put("description", command.description() != null ? command.description().trim() : "");
        patchBody.set("match", updatedMatch);

        JsonNode op = requestJson(ctx, "POST", basePath + "/patchRule?priority=" + priority, patchBody, false);
        pollOperation(ctx, projectId, op);

        SyncedSecurityGroup refreshed = refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region);
        return new RuleOperationResult(refreshed, List.of());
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
        PolicyRef ref = parsePolicyRef(remoteGroupId, region);
        String basePath = policyBasePath(projectId, ref);
        int priority = parsePriorityRuleId(ruleId);
        if (priority >= NGFW_SYSTEM_RULE_MIN_PRIORITY) {
            throw new BizException(ErrorCode.BAD_REQUEST, "系统默认内置规则不支持删除");
        }
        log.info("Deleting GCP NGFW rule: project={}, scope={}, policy={}, priority={}",
                projectId, ref.region(), ref.name(), priority);

        JsonNode op = requestJson(
                ctx,
                "POST",
                basePath + "/removeRule?priority=" + priority,
                objectMapper.createObjectNode(),
                false
        );
        pollOperation(ctx, projectId, op);

        SyncedSecurityGroup refreshed = refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region);
        return new RuleOperationResult(refreshed, List.of());
    }

    @Override
    public RuleOperationResult toggleRuleEnabled(
            ProviderContext ctx,
            String resourceKind,
            String remoteGroupId,
            String region,
            String ruleId,
            boolean enabled
    ) {
        String projectId = requireProjectId(ctx);
        PolicyRef ref = parsePolicyRef(remoteGroupId, region);
        String basePath = policyBasePath(projectId, ref);
        int priority = parsePriorityRuleId(ruleId);
        if (priority >= NGFW_SYSTEM_RULE_MIN_PRIORITY) {
            throw new BizException(ErrorCode.BAD_REQUEST, "系统默认内置规则不支持启停");
        }
        log.info("Toggling GCP NGFW rule: project={}, scope={}, policy={}, priority={}, enabled={}",
                projectId, ref.region(), ref.name(), priority, enabled);

        ObjectNode patchBody = objectMapper.createObjectNode();
        patchBody.put("disabled", !enabled);

        JsonNode op = requestJson(ctx, "POST", basePath + "/patchRule?priority=" + priority, patchBody, false);
        pollOperation(ctx, projectId, op);

        SyncedSecurityGroup refreshed = refreshSecurityGroup(ctx, resourceKind, remoteGroupId, region);
        return new RuleOperationResult(refreshed, List.of());
    }

    private List<PolicyEntry> fetchAllPolicyEntries(
            ProviderContext ctx,
            String projectId,
            boolean fetchDetailIfRulesMissing
    ) {
        String encodedProject = enc(projectId);
        List<PolicyEntry> entries = new ArrayList<>();

        List<JsonNode> policyPages = fetchAggregatedPages(
                ctx,
                "/projects/" + encodedProject + "/aggregated/firewallPolicies",
                true
        );

        if (policyPages.isEmpty()) {
            log.warn("GCP aggregated/firewallPolicies returned no pages for project={}, falling back to /global/firewallPolicies", projectId);
            List<JsonNode> globalPolicies = fetchListPages(
                    ctx,
                    "/projects/" + encodedProject + "/global/firewallPolicies",
                    "items",
                    true
            );
            for (JsonNode policy : globalPolicies) {
                entries.add(resolveFullPolicyEntry(ctx, projectId, "global", policy, fetchDetailIfRulesMissing));
            }
            return entries;
        }

        for (JsonNode page : policyPages) {
            JsonNode items = page.path("items");
            if (!items.isObject()) {
                continue;
            }
            Iterator<Map.Entry<String, JsonNode>> fields = items.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                String scopeKey = entry.getKey();
                JsonNode scopeObj = entry.getValue();

                JsonNode warning = scopeObj.path("warning");
                String warnCode = textOrNull(warning, "code");
                if (warnCode != null && !"NO_RESULTS_ON_PAGE".equals(warnCode)) {
                    log.warn("GCP aggregated firewallPolicies warning: project={}, scope={}, code={}, message={}",
                            projectId, scopeKey, warnCode, textOrNull(warning, "message"));
                }

                String policyRegion = resolvePolicyRegionFromScope(scopeKey);
                JsonNode policiesArr = scopeObj.path("firewallPolicies");
                if (!policiesArr.isArray()) {
                    policiesArr = scopeObj.path("networkFirewallPolicies");
                }
                if (!policiesArr.isArray()) {
                    policiesArr = scopeObj.path("items");
                }
                if (!policiesArr.isArray()) {
                    continue;
                }
                for (JsonNode policy : policiesArr) {
                    entries.add(resolveFullPolicyEntry(ctx, projectId, policyRegion, policy, fetchDetailIfRulesMissing));
                }
            }
        }
        return entries;
    }

    private PolicyEntry resolveFullPolicyEntry(
            ProviderContext ctx,
            String projectId,
            String policyRegion,
            JsonNode policy,
            boolean fetchDetailIfRulesMissing
    ) {
        String policyName = textOrNull(policy, "name");
        if (fetchDetailIfRulesMissing && policyName != null && !policy.path("rules").isArray()) {
            JsonNode detail = requestJson(
                    ctx,
                    "GET",
                    policyBasePath(projectId, new PolicyRef(policyRegion, policyName)),
                    null,
                    true
            );
            if (detail != null) {
                return new PolicyEntry(policyRegion, detail);
            }
        }
        return new PolicyEntry(policyRegion, policy);
    }

    private SyncedServer mapInstance(
            ProviderContext ctx,
            String projectId,
            JsonNode inst,
            String fallbackZone,
            List<String> securityGroupIds
    ) {
        String name = inst.path("name").asText();
        String zone = lastPathSegment(textOrNull(inst, "zone"));
        if (zone == null) {
            zone = fallbackZone;
        }
        String remoteId = zone + "/" + name;
        String status = normalizeGceStatus(inst.path("status").asText("UNKNOWN"));

        String ipv4Public = null;
        String ipv6Public = null;
        String ipv4Private = null;
        JsonNode nics = inst.path("networkInterfaces");
        if (nics.isArray()) {
            for (JsonNode nic : nics) {
                if (ipv4Private == null) {
                    ipv4Private = textOrNull(nic, "networkIP");
                }
                JsonNode accessConfigs = nic.path("accessConfigs");
                if (accessConfigs.isArray()) {
                    for (JsonNode ac : accessConfigs) {
                        if (ipv4Public == null) {
                            ipv4Public = textOrNull(ac, "natIP");
                        }
                    }
                }
                JsonNode ipv6AccessConfigs = nic.path("ipv6AccessConfigs");
                if (ipv6AccessConfigs.isArray()) {
                    for (JsonNode ac6 : ipv6AccessConfigs) {
                        if (ipv6Public == null) {
                            ipv6Public = textOrNull(ac6, "externalIpv6");
                        }
                    }
                }
            }
        }

        Integer diskGib = null;
        String osName = null;
        JsonNode disks = inst.path("disks");
        if (disks.isArray()) {
            int totalDisk = 0;
            boolean hasDisk = false;
            for (JsonNode disk : disks) {
                if (disk.has("diskSizeGb")) {
                    long sz = disk.get("diskSizeGb").asLong(0);
                    if (sz > 0) {
                        totalDisk += (int) sz;
                        hasDisk = true;
                    }
                }
                boolean isBoot = disk.path("boot").asBoolean(false);
                if (osName == null || isBoot) {
                    JsonNode licenses = disk.path("licenses");
                    if (licenses.isArray() && !licenses.isEmpty()) {
                        String lic = lastPathSegment(licenses.get(0).asText(null));
                        if (lic != null) {
                            osName = lic;
                        }
                    }
                }
            }
            if (hasDisk) {
                diskGib = totalDisk;
            }
        }

        String machineTypeName = lastPathSegment(textOrNull(inst, "machineType"));
        MachineSpec spec = resolveMachineSpec(ctx, projectId, zone, machineTypeName);

        Map<String, Object> ext = new LinkedHashMap<>();
        ext.put("instanceId", textOrNull(inst, "id"));
        ext.put("machineType", machineTypeName);
        ext.put("vpcs", extractInstanceVpcNames(inst));

        return new SyncedServer(
                KIND_GCE,
                remoteId,
                name,
                name,
                status,
                zone,
                spec != null ? spec.cpuCores() : null,
                spec != null ? spec.memoryMib() : null,
                diskGib,
                osName,
                ipv4Public,
                ipv6Public,
                ipv4Private,
                securityGroupIds,
                ext
        );
    }

    private MachineSpec resolveMachineSpec(ProviderContext ctx, String projectId, String zone, String machineType) {
        if (machineType == null || machineType.isBlank()) {
            return null;
        }
        Matcher m = CUSTOM_MACHINE_PATTERN.matcher(machineType);
        if (m.find()) {
            try {
                return new MachineSpec(Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)));
            } catch (NumberFormatException ignored) {
            }
        }
        if (zone == null || zone.isBlank()) {
            return null;
        }
        String cacheKey = projectId + "|" + zone + "|" + machineType;
        MachineSpec cached = machineSpecCache.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        String path = "/projects/" + enc(projectId)
                + "/zones/" + enc(zone)
                + "/machineTypes/" + enc(machineType);
        JsonNode mt = requestJson(ctx, "GET", path, null, true);
        if (mt != null && mt.has("guestCpus") && mt.has("memoryMb")) {
            MachineSpec spec = new MachineSpec(mt.get("guestCpus").asInt(), mt.get("memoryMb").asInt());
            machineSpecCache.put(cacheKey, spec);
            return spec;
        }
        return null;
    }

    private List<String> findPoliciesForVpcs(ProviderContext ctx, String projectId, List<String> instanceVpcs) {
        if (instanceVpcs.isEmpty()) {
            return List.of();
        }
        Set<String> vpcSet = new HashSet<>(instanceVpcs);
        List<String> matchedPolicies = new ArrayList<>();
        for (PolicyEntry entry : fetchAllPolicyEntries(ctx, projectId, false)) {
            String policyName = textOrNull(entry.policyNode(), "name");
            if (policyName == null) {
                continue;
            }
            JsonNode assocs = entry.policyNode().path("associations");
            if (assocs.isArray()) {
                for (JsonNode assoc : assocs) {
                    String vpc = lastPathSegment(textOrNull(assoc, "attachmentTarget"));
                    if (vpc != null && vpcSet.contains(vpc)) {
                        matchedPolicies.add(entry.region() + "/" + policyName);
                        break;
                    }
                }
            }
        }
        return matchedPolicies;
    }

    private SyncedSecurityGroup mapNgfwPolicy(JsonNode policy, String policyRegion, List<String> boundServers) {
        String name = policy.path("name").asText();
        String remoteId = policyRegion + "/" + name;
        String desc = policy.path("description").asText("");

        String defaultIn = "goto_next";
        String defaultOut = "goto_next";
        List<NormalizedFirewallRule> userRules = new ArrayList<>();

        JsonNode rulesArr = policy.path("rules");
        if (rulesArr.isArray()) {
            for (JsonNode r : rulesArr) {
                int priority = r.path("priority").asInt(-1);
                if (priority < 0) {
                    continue;
                }
                String rawDir = r.path("direction").asText("INGRESS");
                String direction = "EGRESS".equalsIgnoreCase(rawDir) ? "outbound" : "inbound";
                String rawAction = r.path("action").asText("allow").toLowerCase(Locale.ROOT);
                String normalizedAction = "deny".equals(rawAction) ? "drop" : rawAction;

                if (priority >= NGFW_SYSTEM_RULE_MIN_PRIORITY) {
                    if ("inbound".equals(direction)) {
                        defaultIn = normalizedAction;
                    } else {
                        defaultOut = normalizedAction;
                    }
                    continue;
                }

                userRules.add(mapNgfwRule(r, priority, direction, normalizedAction));
            }
        }

        return new SyncedSecurityGroup(
                KIND_NGFW_POLICY,
                remoteId,
                name,
                policyRegion,
                desc,
                defaultIn,
                defaultOut,
                userRules,
                boundServers
        );
    }

    private NormalizedFirewallRule mapNgfwRule(JsonNode r, int priority, String direction, String normalizedAction) {
        JsonNode match = r.path("match");

        List<String> ipRanges = new ArrayList<>();
        JsonNode rangesNode = "outbound".equals(direction) ? match.path("destIpRanges") : match.path("srcIpRanges");
        if (rangesNode.isArray()) {
            for (JsonNode ip : rangesNode) {
                String val = ip.asText();
                if (val != null && !val.isBlank()) {
                    ipRanges.add(val.trim());
                }
            }
        }
        String cidr = ipRanges.isEmpty() ? null : String.join(", ", ipRanges);
        String remoteGroup = cidr == null ? summarizeNonIpTargets(match, direction) : null;

        String protocol = "all";
        String portRange = "all";
        JsonNode l4Configs = match.path("layer4Configs");
        if (l4Configs.isArray() && !l4Configs.isEmpty()) {
            if (l4Configs.size() == 1) {
                JsonNode cfg = l4Configs.get(0);
                protocol = normalizeGcpProtocolForDisplay(cfg.path("ipProtocol").asText("all"));
                portRange = formatPortsNode(cfg.path("ports"));
            } else {
                protocol = "multi";
                List<String> parts = new ArrayList<>();
                for (JsonNode cfg : l4Configs) {
                    String p = normalizeGcpProtocolForDisplay(cfg.path("ipProtocol").asText("all"));
                    String ports = formatPortsNode(cfg.path("ports"));
                    parts.add("all".equals(ports) ? p : p + ":" + ports);
                }
                portRange = String.join("; ", parts);
            }
        }

        boolean isIpv6 = (cidr != null && cidr.contains(":")) || "icmpv6".equals(protocol);
        String ipVersion = isIpv6 ? "ipv6" : "ipv4";

        String description = textOrNull(r, "description");
        if (description == null) {
            description = textOrNull(r, "ruleName");
        }
        boolean disabled = r.path("disabled").asBoolean(false);

        return new NormalizedFirewallRule(
                String.valueOf(priority),
                direction,
                normalizedAction,
                ipVersion,
                protocol,
                portRange,
                cidr,
                remoteGroup,
                priority,
                description,
                disabled
        );
    }

    private String summarizeNonIpTargets(JsonNode match, String direction) {
        List<String> tags = new ArrayList<>();
        boolean isOutbound = "outbound".equals(direction);
        collectSummaryTokens(match.path(isOutbound ? "destFqdns" : "srcFqdns"), "fqdn", tags);
        collectSummaryTokens(match.path(isOutbound ? "destAddressGroups" : "srcAddressGroups"), "addrGroup", tags);
        collectSummaryTokens(match.path(isOutbound ? "destRegionCodes" : "srcRegionCodes"), "region", tags);
        collectSummaryTokens(match.path(isOutbound ? "destThreatIntelligences" : "srcThreatIntelligences"), "threat", tags);
        if (!isOutbound) {
            collectSummaryTokens(match.path("srcSecureTags"), "secureTag", tags);
        }
        return tags.isEmpty() ? null : String.join(", ", tags);
    }

    private void collectSummaryTokens(JsonNode arr, String prefix, List<String> out) {
        if (!arr.isArray()) {
            return;
        }
        for (JsonNode item : arr) {
            String val = item.isObject() ? textOrNull(item, "name") : item.asText(null);
            if (val != null && !val.isBlank()) {
                out.add(prefix + ":" + lastPathSegmentOrSelf(val.trim()));
            }
        }
    }

    private ObjectNode buildNewRuleBody(AddRuleCommand cmd, int priority) {
        String direction = "outbound".equalsIgnoreCase(cmd.direction()) ? "EGRESS" : "INGRESS";
        ObjectNode rule = objectMapper.createObjectNode();
        rule.put("priority", priority);
        rule.put("direction", direction);
        rule.put("action", toGcpNgfwAction(cmd.action()));
        if (cmd.description() != null && !cmd.description().isBlank()) {
            rule.put("description", cmd.description().trim());
        }
        rule.set("match", buildMatchNode(direction, cmd.protocol(), cmd.portRange(), cmd.cidr(), null));
        return rule;
    }

    private ObjectNode buildMatchNode(
            String direction,
            String rawProtocol,
            String rawPortRange,
            String rawCidr,
            ObjectNode existingMatch
    ) {
        ObjectNode match = existingMatch != null ? existingMatch : objectMapper.createObjectNode();
        ArrayNode l4Arr = objectMapper.createArrayNode();
        boolean hasIpv6Protocol = false;

        if ("multi".equalsIgnoreCase(rawProtocol != null ? rawProtocol.trim() : "")) {
            String spec = rawPortRange != null ? rawPortRange : "";
            for (String segment : spec.split(";")) {
                String trimmed = segment.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int colon = trimmed.indexOf(':');
                String segProto = colon > 0 ? trimmed.substring(0, colon).trim() : trimmed;
                String segPorts = colon > 0 ? trimmed.substring(colon + 1).trim() : "all";
                String gcpProto = toGcpLayer4Protocol(segProto);
                if ("58".equals(gcpProto)) {
                    hasIpv6Protocol = true;
                }
                l4Arr.add(buildLayer4Config(gcpProto, segPorts));
            }
            if (l4Arr.isEmpty()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "多协议规则格式无效，示例: tcp:80,443; udp:53; icmp");
            }
        } else {
            String gcpProto = toGcpLayer4Protocol(rawProtocol);
            if ("58".equals(gcpProto)) {
                hasIpv6Protocol = true;
            }
            l4Arr.add(buildLayer4Config(gcpProto, rawPortRange));
        }
        match.set("layer4Configs", l4Arr);

        ArrayNode rangeArr = objectMapper.createArrayNode();
        List<String> cidrs = parseCidrList(rawCidr, hasIpv6Protocol);
        cidrs.forEach(rangeArr::add);
        if ("EGRESS".equalsIgnoreCase(direction)) {
            match.set("destIpRanges", rangeArr);
        } else {
            match.set("srcIpRanges", rangeArr);
        }
        return match;
    }

    private ObjectNode buildLayer4Config(String gcpProto, String rawPortRange) {
        ObjectNode l4 = objectMapper.createObjectNode();
        l4.put("ipProtocol", gcpProto);
        if ("tcp".equals(gcpProto) || "udp".equals(gcpProto)) {
            List<String> ports = parsePortList(rawPortRange);
            if (!ports.isEmpty()) {
                ArrayNode portsArr = objectMapper.createArrayNode();
                ports.forEach(portsArr::add);
                l4.set("ports", portsArr);
            }
        }
        return l4;
    }

    private String toGcpNgfwAction(String rawAction) {
        if (rawAction != null && ("drop".equalsIgnoreCase(rawAction.trim()) || "deny".equalsIgnoreCase(rawAction.trim()))) {
            return "deny";
        }
        return "allow";
    }

    private String toGcpLayer4Protocol(String rawProtocol) {
        if (rawProtocol == null || rawProtocol.isBlank()) {
            return "all";
        }
        String p = rawProtocol.trim().toLowerCase(Locale.ROOT);
        return switch (p) {
            case "all" -> "all";
            case "tcp", "udp", "icmp", "esp", "ah", "sctp", "ipip" -> p;
            case "icmpv6", "ipv6-icmp", "58" -> "58";
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "Unsupported GCP NGFW protocol: " + rawProtocol);
        };
    }

    private String normalizeGcpProtocolForDisplay(String raw) {
        if (raw == null || raw.isBlank()) {
            return "all";
        }
        String p = raw.trim().toLowerCase(Locale.ROOT);
        if ("58".equals(p) || "ipv6-icmp".equals(p)) {
            return "icmpv6";
        }
        return p;
    }

    private String formatPortsNode(JsonNode portsNode) {
        if (!portsNode.isArray() || portsNode.isEmpty()) {
            return "all";
        }
        List<String> list = new ArrayList<>();
        for (JsonNode p : portsNode) {
            String val = p.asText();
            if (val != null && !val.isBlank()) {
                list.add(val.trim());
            }
        }
        return list.isEmpty() ? "all" : String.join(",", list);
    }

    private List<String> parsePortList(String rawPortRange) {
        if (rawPortRange == null || rawPortRange.isBlank()
                || "all".equalsIgnoreCase(rawPortRange.trim())
                || "-1/-1".equals(rawPortRange.trim())) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String token : rawPortRange.split(",")) {
            String cleaned = token.trim().replace('/', '-');
            if (cleaned.isEmpty()) {
                continue;
            }
            if (!cleaned.matches("^\\d{1,5}(?:-\\d{1,5})?$")) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Invalid port range: " + rawPortRange);
            }
            out.add(cleaned);
        }
        return out;
    }

    private List<String> parseCidrList(String rawCidr, boolean ipv6Default) {
        if (rawCidr == null || rawCidr.isBlank() || "any".equalsIgnoreCase(rawCidr.trim())) {
            return List.of(ipv6Default ? "::/0" : "0.0.0.0/0");
        }
        List<String> out = new ArrayList<>();
        for (String part : rawCidr.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                if ("any".equalsIgnoreCase(trimmed)) {
                    out.add(ipv6Default ? "::/0" : "0.0.0.0/0");
                } else {
                    out.add(trimmed);
                }
            }
        }
        return out.isEmpty() ? List.of(ipv6Default ? "::/0" : "0.0.0.0/0") : out;
    }

    private Set<Integer> collectRulePriorities(JsonNode policy) {
        Set<Integer> used = new HashSet<>();
        JsonNode rules = policy.path("rules");
        if (rules.isArray()) {
            for (JsonNode r : rules) {
                if (r.has("priority")) {
                    used.add(r.get("priority").asInt());
                }
            }
        }
        return used;
    }

    private JsonNode findRuleByPriority(JsonNode policy, int priority) {
        JsonNode rules = policy.path("rules");
        if (rules.isArray()) {
            for (JsonNode r : rules) {
                if (r.path("priority").asInt(-1) == priority) {
                    return r;
                }
            }
        }
        return null;
    }

    private static int clampNgfwPriority(int raw) {
        return Math.max(0, Math.min(NGFW_MAX_USER_PRIORITY, raw));
    }

    private static int allocateFreePriority(int desired, Set<Integer> used) {
        int candidate = clampNgfwPriority(desired);
        while (used.contains(candidate) && candidate < NGFW_MAX_USER_PRIORITY) {
            candidate++;
        }
        if (used.contains(candidate)) {
            candidate = 0;
            while (used.contains(candidate) && candidate < desired) {
                candidate++;
            }
        }
        if (used.contains(candidate)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "No free NGFW rule priority available");
        }
        return candidate;
    }

    private static int parsePriorityRuleId(String ruleId) {
        try {
            return Integer.parseInt(ruleId.trim());
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid GCP NGFW rule priority id: " + ruleId);
        }
    }

    private void pollOperation(ProviderContext ctx, String projectId, JsonNode opNode) {
        if (opNode == null || opNode.isEmpty()) {
            return;
        }
        checkOperationError(opNode);
        if ("DONE".equalsIgnoreCase(opNode.path("status").asText())) {
            return;
        }
        String opName = textOrNull(opNode, "name");
        if (opName == null) {
            return;
        }
        String regionName = lastPathSegment(textOrNull(opNode, "region"));
        String opPath = regionName != null
                ? "/projects/" + enc(projectId) + "/regions/" + enc(regionName) + "/operations/" + enc(opName)
                : "/projects/" + enc(projectId) + "/global/operations/" + enc(opName);
        log.debug("Polling GCP operation: project={}, opName={}, opPath={}", projectId, opName, opPath);

        long timeoutMs = Math.max(1000L, properties.getProviders().getGcpOperationPollTimeoutMs());
        long deadline = System.currentTimeMillis() + timeoutMs;

        while (System.currentTimeMillis() < deadline) {
            try {
                Thread.sleep(OPERATION_POLL_INTERVAL_MS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new BizException(ErrorCode.INTERNAL_ERROR, "Interrupted while waiting for GCP operation");
            }
            JsonNode latest = requestJson(ctx, "GET", opPath, null, false);
            checkOperationError(latest);
            if ("DONE".equalsIgnoreCase(latest.path("status").asText())) {
                return;
            }
        }
        log.error("GCP operation timed out after {}ms: project={}, opName={}", timeoutMs, projectId, opName);
        throw new BizException(ErrorCode.BAD_REQUEST, "GCP operation timed out: " + opName);
    }

    private void checkOperationError(JsonNode opNode) {
        JsonNode errors = opNode.path("error").path("errors");
        if (errors.isArray() && !errors.isEmpty()) {
            JsonNode first = errors.get(0);
            String code = first.path("code").asText("");
            String msg = first.path("message").asText("Operation failed");
            log.error("GCP operation error: code={}, message={}", code, msg);
            throw new BizException(
                    ErrorCode.BAD_REQUEST,
                    code.isBlank() ? "GCP operation error: " + msg : "GCP operation error (" + code + "): " + msg
            );
        }
    }

    private List<JsonNode> fetchAggregatedPages(ProviderContext ctx, String basePath, boolean allowForbiddenOrNotFound) {
        List<JsonNode> pages = new ArrayList<>();
        String pageToken = null;
        int guard = 0;
        while (guard++ < 50) {
            String path = basePath;
            if (pageToken != null && !pageToken.isBlank()) {
                path += (basePath.contains("?") ? "&" : "?") + "pageToken=" + enc(pageToken);
            }
            JsonNode page = requestJson(ctx, "GET", path, null, allowForbiddenOrNotFound);
            if (page == null) {
                break;
            }
            pages.add(page);
            pageToken = textOrNull(page, "nextPageToken");
            if (pageToken == null) {
                break;
            }
        }
        return pages;
    }

    private List<JsonNode> fetchListPages(ProviderContext ctx, String basePath, String arrayField, boolean allowForbiddenOrNotFound) {
        List<JsonNode> out = new ArrayList<>();
        String pageToken = null;
        int guard = 0;
        while (guard++ < 50) {
            String path = basePath;
            if (pageToken != null && !pageToken.isBlank()) {
                path += (basePath.contains("?") ? "&" : "?") + "pageToken=" + enc(pageToken);
            }
            JsonNode page = requestJson(ctx, "GET", path, null, allowForbiddenOrNotFound);
            if (page == null) {
                break;
            }
            JsonNode arr = page.path(arrayField);
            if (arr.isArray()) {
                arr.forEach(out::add);
            }
            pageToken = textOrNull(page, "nextPageToken");
            if (pageToken == null) {
                break;
            }
        }
        return out;
    }

    private JsonNode requestJson(
            ProviderContext ctx,
            String method,
            String path,
            Object bodyObj,
            boolean allowNotFoundOrForbidden
    ) {
        String baseUrl = properties.getProviders().getGcpComputeBaseUrl();
        if (baseUrl.endsWith("/")) {
            baseUrl = baseUrl.substring(0, baseUrl.length() - 1);
        }
        String fullUrl = baseUrl + path;

        byte[] bodyBytes = null;
        if (bodyObj != null) {
            try {
                bodyBytes = (bodyObj instanceof JsonNode jn)
                        ? objectMapper.writeValueAsBytes(jn)
                        : objectMapper.writeValueAsBytes(bodyObj);
            } catch (Exception e) {
                throw new BizException(ErrorCode.INTERNAL_ERROR, "Failed to serialize GCP request");
            }
        }

        ProxyHttpClientFactory.ProxyHttpResponse resp = sendWithBearer(ctx, method, fullUrl, bodyBytes);
        if (resp.statusCode() == 401) {
            log.warn("GCP Compute API returned 401 for {} {}, invalidating cached token and retrying", method, path);
            authClient.invalidate(ctx);
            resp = sendWithBearer(ctx, method, fullUrl, bodyBytes);
        }

        String respStr = resp.bodyString();
        if (allowNotFoundOrForbidden && (resp.statusCode() == 403 || resp.statusCode() == 404)) {
            log.warn("GCP Compute API tolerated HTTP {} for {} {}: {}",
                    resp.statusCode(), method, path, extractGcpError(resp.statusCode(), respStr));
            return null;
        }

        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            String errMsg = extractGcpError(resp.statusCode(), respStr);
            log.error("GCP Compute API error for {} {}: {}", method, path, errMsg);
            throw new BizException(ErrorCode.BAD_REQUEST, errMsg);
        }

        if (respStr == null || respStr.isBlank()) {
            return objectMapper.createObjectNode();
        }
        try {
            return objectMapper.readTree(respStr);
        } catch (Exception e) {
            log.error("Invalid JSON from GCP Compute API for {} {}: {}", method, path, e.getMessage());
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid JSON from Google Cloud Compute API");
        }
    }

    private ProxyHttpClientFactory.ProxyHttpResponse sendWithBearer(
            ProviderContext ctx,
            String method,
            String fullUrl,
            byte[] bodyBytes
    ) {
        String token = authClient.getAccessToken(ctx);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer " + token);
        headers.put("Accept", "application/json");
        if (bodyBytes != null) {
            headers.put("Content-Type", "application/json");
        }
        HttpClient client = proxyService.getHttpClient(ctx.proxyId());
        try {
            return clientFactory.execute(client, method, fullUrl, headers, bodyBytes);
        } catch (Exception e) {
            log.error("GCP HTTP transport failed for {} {}: {}", method, fullUrl, e.getMessage(), e);
            throw new BizException(ErrorCode.BAD_REQUEST, "Google Cloud API request failed: " + e.getMessage());
        }
    }

    private String extractGcpError(int status, String body) {
        if (body != null && !body.isBlank()) {
            try {
                JsonNode err = objectMapper.readTree(body).path("error");
                String message = textOrNull(err, "message");
                String statusText = textOrNull(err, "status");
                if (message != null) {
                    String base = "GCP Compute API (" + status
                            + (statusText != null ? " " + statusText : "")
                            + "): " + message;
                    if (status == 403 && message.toLowerCase(Locale.ROOT).contains("not been used in project")) {
                        return base + "（请先在 GCP 控制台启用 compute.googleapis.com）";
                    }
                    return base;
                }
            } catch (Exception ignored) {
            }
        }
        return "GCP Compute API returned HTTP " + status;
    }

    private String policyBasePath(String projectId, PolicyRef ref) {
        if ("global".equalsIgnoreCase(ref.region())) {
            return "/projects/" + enc(projectId) + "/global/firewallPolicies/" + enc(ref.name());
        }
        return "/projects/" + enc(projectId)
                + "/regions/" + enc(ref.region())
                + "/firewallPolicies/" + enc(ref.name());
    }

    private static String resolvePolicyRegionFromScope(String scopeKey) {
        if ("global".equalsIgnoreCase(scopeKey)) {
            return "global";
        }
        if (scopeKey != null && scopeKey.startsWith("regions/")) {
            return scopeKey.substring("regions/".length());
        }
        return scopeKey != null ? scopeKey : "global";
    }

    private static Set<String> resolvePolicyBoundServers(JsonNode policy, Map<String, Set<String>> vpcToServers) {
        Set<String> bound = new LinkedHashSet<>();
        JsonNode associations = policy.path("associations");
        if (associations.isArray()) {
            for (JsonNode assoc : associations) {
                String vpcName = lastPathSegment(textOrNull(assoc, "attachmentTarget"));
                if (vpcName != null) {
                    bound.addAll(vpcToServers.getOrDefault(vpcName, Set.of()));
                }
            }
        }
        return bound;
    }

    private static List<String> extractInstanceVpcNames(JsonNode inst) {
        List<String> vpcs = new ArrayList<>();
        JsonNode nics = inst.path("networkInterfaces");
        if (nics.isArray()) {
            for (JsonNode nic : nics) {
                String vpc = lastPathSegment(textOrNull(nic, "network"));
                if (vpc != null && !vpcs.contains(vpc)) {
                    vpcs.add(vpc);
                }
            }
        }
        return vpcs;
    }

    private static String normalizeGceStatus(String raw) {
        if (raw == null || raw.isBlank()) {
            return "unknown";
        }
        return switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "RUNNING" -> "running";
            case "TERMINATED", "STOPPED" -> "stopped";
            case "SUSPENDED" -> "suspended";
            case "PROVISIONING", "STAGING", "PENDING" -> "starting";
            case "STOPPING", "SUSPENDING" -> "stopping";
            case "REPAIRING" -> "repairing";
            default -> raw.trim().toLowerCase(Locale.ROOT);
        };
    }

    private static ZoneAndName parseZoneAndName(String remoteId, String fallbackRegion) {
        if (remoteId == null || remoteId.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP instance id is required");
        }
        int slash = remoteId.indexOf('/');
        if (slash > 0 && slash + 1 < remoteId.length()) {
            return new ZoneAndName(remoteId.substring(0, slash), remoteId.substring(slash + 1));
        }
        if (fallbackRegion != null && !fallbackRegion.isBlank()) {
            return new ZoneAndName(fallbackRegion.trim(), remoteId.trim());
        }
        throw new BizException(ErrorCode.BAD_REQUEST, "Invalid GCP instance remoteId (expected zone/name): " + remoteId);
    }

    private static PolicyRef parsePolicyRef(String remoteId, String fallbackRegion) {
        if (remoteId == null || remoteId.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP NGFW policy id is required");
        }
        int slash = remoteId.indexOf('/');
        if (slash > 0 && slash + 1 < remoteId.length()) {
            return new PolicyRef(remoteId.substring(0, slash), remoteId.substring(slash + 1));
        }
        String region = (fallbackRegion != null && !fallbackRegion.isBlank()) ? fallbackRegion.trim() : "global";
        return new PolicyRef(region, remoteId.trim());
    }

    private String requireProjectId(ProviderContext ctx) {
        String projectId = ctx.scopeString("projectId");
        if (projectId == null || projectId.isBlank()) {
            projectId = ctx.credential("jsonProjectId");
        }
        if (projectId == null || projectId.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Project ID is required");
        }
        return projectId.trim();
    }

    private static boolean isStatus403(String msg) {
        return msg != null && msg.contains("(403");
    }

    private static String lastPathSegment(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        int idx = url.lastIndexOf('/');
        String seg = idx >= 0 && idx + 1 < url.length() ? url.substring(idx + 1).trim() : url.trim();
        return seg.isEmpty() ? null : seg;
    }

    private static String lastPathSegmentOrSelf(String val) {
        String seg = lastPathSegment(val);
        return seg != null ? seg : val;
    }

    private static String textOrNull(JsonNode node, String field) {
        if (node == null || !node.hasNonNull(field)) {
            return null;
        }
        String v = node.get(field).asText();
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String enc(String val) {
        return URLEncoder.encode(val, StandardCharsets.UTF_8);
    }

    private record MachineSpec(int cpuCores, int memoryMib) {
    }

    private record ZoneAndName(String zone, String name) {
    }

    private record PolicyRef(String region, String name) {
    }

    private record PolicyEntry(String region, JsonNode policyNode) {
    }
}
