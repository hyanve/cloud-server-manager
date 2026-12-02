package com.cloudserver.manager.securitygroup;

import com.cloudserver.manager.account.CloudAccountService;
import com.cloudserver.manager.account.entity.CloudAccountEntity;
import com.cloudserver.manager.account.mapper.CloudAccountMapper;
import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.compute.CloudSyncService;
import com.cloudserver.manager.network.GeoIpService;
import com.cloudserver.manager.provider.AddRuleCommand;
import com.cloudserver.manager.provider.CloudProviderSpi;
import com.cloudserver.manager.provider.NormalizedFirewallRule;
import com.cloudserver.manager.provider.PowerAction;
import com.cloudserver.manager.provider.ProviderContext;
import com.cloudserver.manager.provider.ProviderRegistry;
import com.cloudserver.manager.provider.ProviderType;
import com.cloudserver.manager.provider.RegionOption;
import com.cloudserver.manager.provider.RuleOperationResult;
import com.cloudserver.manager.provider.SyncedSecurityGroup;
import com.cloudserver.manager.provider.SyncedServer;
import com.cloudserver.manager.securitygroup.entity.SecurityGroupEntity;
import com.cloudserver.manager.securitygroup.mapper.SecurityGroupMapper;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SecurityGroupServiceConcurrencyTest {

    @Test
    void shouldSerializeConcurrentRuleMutationsForSameSecurityGroup() throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        SecurityGroupMapper sgMapper = mock(SecurityGroupMapper.class);
        CloudAccountMapper accountMapper = mock(CloudAccountMapper.class);
        CloudAccountService accountService = mock(CloudAccountService.class);
        CloudSyncService syncService = mock(CloudSyncService.class);
        GeoIpService geoIpService = mock(GeoIpService.class);
        AuditService auditService = mock(AuditService.class);

        SecurityGroupEntity groupEntity = new SecurityGroupEntity();
        groupEntity.setId("sg-1");
        groupEntity.setAccountId("acc-1");
        groupEntity.setProviderType("gcp");
        groupEntity.setResourceKind("gcp_ngfw_policy");
        groupEntity.setRemoteId("global/my-ngfw");
        groupEntity.setName("my-ngfw");
        groupEntity.setRegion("global");
        groupEntity.setRulesJson("[]");
        groupEntity.setBoundServerIdsJson("[]");
        groupEntity.setSyncedAt(1700000000000L);

        CloudAccountEntity accountEntity = new CloudAccountEntity();
        accountEntity.setId("acc-1");
        accountEntity.setName("GCP Prod");
        accountEntity.setProviderType("gcp");

        when(sgMapper.selectById("sg-1")).thenReturn(groupEntity);
        when(accountService.requireEntity("acc-1")).thenReturn(accountEntity);
        when(accountService.buildProviderContext(accountEntity)).thenReturn(
                new ProviderContext("acc-1", ProviderType.GCP, null, Map.of(), Map.of("projectId", "p1"))
        );
        when(syncService.toSecurityGroupEntity(any(), any(), anyLong())).thenAnswer(inv -> {
            SyncedSecurityGroup sg = inv.getArgument(1);
            long ts = inv.getArgument(2);
            SecurityGroupEntity e = new SecurityGroupEntity();
            e.setId("sg-1");
            e.setAccountId("acc-1");
            e.setProviderType("gcp");
            e.setResourceKind(sg.resourceKind());
            e.setRemoteId(sg.remoteId());
            e.setName(sg.name());
            e.setRegion(sg.region());
            e.setRulesJson(objectMapper.writeValueAsString(sg.rules()));
            e.setBoundServerIdsJson("[]");
            e.setSyncedAt(ts);
            return e;
        });

        AtomicInteger activeCalls = new AtomicInteger(0);
        AtomicInteger maxConcurrent = new AtomicInteger(0);
        CountDownLatch firstEnteredSpi = new CountDownLatch(1);
        CountDownLatch allowFirstToFinish = new CountDownLatch(1);
        Map<String, Boolean> ruleDisabledState = new ConcurrentHashMap<>();
        ruleDisabledState.put("1000", false);
        ruleDisabledState.put("1001", false);

        CloudProviderSpi stubSpi = new CloudProviderSpi() {
            @Override
            public ProviderType providerType() {
                return ProviderType.GCP;
            }

            @Override
            public String validateCredentials(ProviderContext ctx) {
                return "";
            }

            @Override
            public List<RegionOption> listRegions(ProviderContext ctx) {
                return List.of();
            }

            @Override
            public SyncResult syncAll(ProviderContext ctx) {
                return new SyncResult(List.of(), List.of());
            }

            @Override
            public void executePowerAction(ProviderContext ctx, String resourceKind, String remoteId, String region, PowerAction action) {
            }

            @Override
            public SyncedServer refreshServer(ProviderContext ctx, String resourceKind, String remoteId, String region) {
                return null;
            }

            @Override
            public SyncedSecurityGroup refreshSecurityGroup(ProviderContext ctx, String resourceKind, String remoteId, String region) {
                return null;
            }

            @Override
            public RuleOperationResult addRules(ProviderContext ctx, String resourceKind, String remoteGroupId, String region, List<AddRuleCommand> commands) {
                return null;
            }

            @Override
            public RuleOperationResult updateRule(ProviderContext ctx, String resourceKind, String remoteGroupId, String region, String ruleId, AddRuleCommand command) {
                return null;
            }

            @Override
            public RuleOperationResult deleteRule(ProviderContext ctx, String resourceKind, String remoteGroupId, String region, String direction, String ruleId) {
                return null;
            }

            @Override
            public RuleOperationResult toggleRuleEnabled(ProviderContext ctx, String resourceKind, String remoteGroupId, String region, String ruleId, boolean enabled) {
                int current = activeCalls.incrementAndGet();
                maxConcurrent.accumulateAndGet(current, Math::max);
                try {
                    firstEnteredSpi.countDown();
                    assertTrue(allowFirstToFinish.await(3, TimeUnit.SECONDS));
                    Thread.sleep(30L);
                    ruleDisabledState.put(ruleId, !enabled);
                    List<NormalizedFirewallRule> rules = List.of(
                            new NormalizedFirewallRule("1000", "inbound", "allow", "ipv4", "tcp", "80", "0.0.0.0/0", null, 1000, "HTTP", ruleDisabledState.get("1000")),
                            new NormalizedFirewallRule("1001", "inbound", "allow", "ipv4", "tcp", "443", "0.0.0.0/0", null, 1001, "HTTPS", ruleDisabledState.get("1001"))
                    );
                    return new RuleOperationResult(
                            new SyncedSecurityGroup("gcp_ngfw_policy", "global/my-ngfw", "my-ngfw", "global", "", "goto_next", "goto_next", rules, List.of()),
                            List.of()
                    );
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException(e);
                } finally {
                    activeCalls.decrementAndGet();
                }
            }
        };

        SecurityGroupService service = new SecurityGroupService(
                sgMapper,
                accountMapper,
                accountService,
                syncService,
                new ProviderRegistry(List.of(stubSpi)),
                geoIpService,
                auditService,
                objectMapper
        );

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            Future<SecurityGroupService.RuleOperationView> f1 = pool.submit(() -> {
                ready.countDown();
                start.await(2, TimeUnit.SECONDS);
                return service.toggleRuleEnabled("sg-1", "1000", false, "u1", "127.0.0.1");
            });
            Future<SecurityGroupService.RuleOperationView> f2 = pool.submit(() -> {
                ready.countDown();
                start.await(2, TimeUnit.SECONDS);
                return service.toggleRuleEnabled("sg-1", "1001", false, "u1", "127.0.0.1");
            });

            assertTrue(ready.await(2, TimeUnit.SECONDS));
            start.countDown();

            assertTrue(firstEnteredSpi.await(2, TimeUnit.SECONDS));
            // Give the second thread a moment to enter withPendingRule and block on the group lock
            Thread.sleep(60L);
            List<String> pendingDuringExecution = service.getDetail("sg-1").pendingRuleIds();
            assertEquals(List.of("1000", "1001"), pendingDuringExecution);

            allowFirstToFinish.countDown();
            SecurityGroupService.RuleOperationView r1 = f1.get(5, TimeUnit.SECONDS);
            SecurityGroupService.RuleOperationView r2 = f2.get(5, TimeUnit.SECONDS);
            assertTrue(!r1.group().pendingRuleIds().contains("1000"));
            assertTrue(!r2.group().pendingRuleIds().contains("1001"));
            assertTrue(service.getDetail("sg-1").pendingRuleIds().isEmpty());
        } finally {
            pool.shutdownNow();
        }

        assertEquals(1, maxConcurrent.get(), "Same security group mutations must execute serially");
        assertTrue(ruleDisabledState.get("1000"));
        assertTrue(ruleDisabledState.get("1001"));
    }
}
