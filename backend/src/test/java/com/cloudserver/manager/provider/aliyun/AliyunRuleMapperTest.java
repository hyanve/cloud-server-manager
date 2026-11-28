package com.cloudserver.manager.provider.aliyun;

import com.cloudserver.manager.common.BizException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AliyunRuleMapperTest {

    @Test
    void shouldMapPortRangesAndProtocolsBidirectionally() {
        assertEquals("22/22", AliyunRuleMapper.toAliyunPortRange("tcp", "22"));
        assertEquals("8000/8100", AliyunRuleMapper.toAliyunPortRange("tcp", "8000-8100"));
        assertEquals("8000/8100", AliyunRuleMapper.toAliyunPortRange("udp", "8000/8100"));
        assertEquals("-1/-1", AliyunRuleMapper.toAliyunPortRange("tcp", "all"));
        assertEquals("-1/-1", AliyunRuleMapper.toAliyunPortRange("icmp", "22"));
        assertEquals("-1/-1", AliyunRuleMapper.toAliyunPortRange("all", null));

        assertEquals("22", AliyunRuleMapper.fromAliyunPortRange("22/22"));
        assertEquals("8000-8100", AliyunRuleMapper.fromAliyunPortRange("8000/8100"));
        assertEquals("all", AliyunRuleMapper.fromAliyunPortRange("-1/-1"));

        assertThrows(BizException.class, () -> AliyunRuleMapper.toAliyunPortRange("tcp", "9000-8000"));
        assertThrows(BizException.class, () -> AliyunRuleMapper.toAliyunPortRange("tcp", "70000"));
        assertThrows(BizException.class, () -> AliyunRuleMapper.toAliyunProtocol("sctp"));
    }

    @Test
    void shouldMapDirectionPolicyAndIpv6Detection() {
        assertEquals("outbound", AliyunRuleMapper.fromAliyunDirection("egress"));
        assertEquals("inbound", AliyunRuleMapper.fromAliyunDirection("ingress"));
        assertTrue(AliyunRuleMapper.isOutbound("outbound"));
        assertFalse(AliyunRuleMapper.isOutbound("inbound"));

        assertEquals("accept", AliyunRuleMapper.toAliyunPolicy("allow"));
        assertEquals("drop", AliyunRuleMapper.toAliyunPolicy("drop"));
        assertEquals("allow", AliyunRuleMapper.fromAliyunPolicy("Accept"));
        assertEquals("drop", AliyunRuleMapper.fromAliyunPolicy("Drop"));

        assertTrue(AliyunRuleMapper.isIpv6Cidr("2001:db8::/32"));
        assertFalse(AliyunRuleMapper.isIpv6Cidr("1.2.3.4/32"));
    }
}
