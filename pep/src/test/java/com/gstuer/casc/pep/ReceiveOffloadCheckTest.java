package com.gstuer.casc.pep;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReceiveOffloadCheckTest {
    // Excerpt of "ethtool -k eth0" of a Raspberry Pi 5 with the default offloads
    private static final String DEFAULT_FEATURES = """
            Features for eth0:
            rx-checksumming: on
            tx-checksumming: on
            	tx-checksum-ipv4: on
            generic-segmentation-offload: on
            generic-receive-offload: on
            large-receive-offload: off [fixed]
            rx-gro-hw: off [fixed]
            tx-gso-list: off [fixed]
            rx-gro-list: off
            rx-udp-gro-forwarding: off
            """;

    @Test
    void testDefaultOffloadsMergeTcpSegments() {
        assertEquals(List.of("generic-receive-offload"), ReceiveOffloadCheck.enabledOffloads(DEFAULT_FEATURES));
    }

    @Test
    void testNoOffloadEnabled() {
        String features = DEFAULT_FEATURES.replace("generic-receive-offload: on", "generic-receive-offload: off");
        assertEquals(List.of(), ReceiveOffloadCheck.enabledOffloads(features));
    }

    @Test
    void testUdpOffloadsAndFixedOffloadsAreFound() {
        String features = DEFAULT_FEATURES
                .replace("large-receive-offload: off [fixed]", "large-receive-offload: on [fixed]")
                .replace("rx-udp-gro-forwarding: off", "rx-udp-gro-forwarding: on");
        assertEquals(List.of("generic-receive-offload", "large-receive-offload", "rx-udp-gro-forwarding"),
                ReceiveOffloadCheck.enabledOffloads(features));
    }

    @Test
    void testWarningNamesTheMergedProtocolsAndTheCommand() {
        String tcp = ReceiveOffloadCheck.describe("eth0", List.of("generic-receive-offload"));
        assertTrue(tcp.contains("merges received TCP segments (generic-receive-offload)"), tcp);
        assertTrue(tcp.endsWith("ethtool -K eth0 gro off"), tcp);

        String both = ReceiveOffloadCheck.describe("eth1", List.of("generic-receive-offload", "rx-udp-gro-forwarding"));
        assertTrue(both.contains("TCP segments and UDP datagrams"), both);
        assertTrue(both.endsWith("ethtool -K eth1 gro off rx-udp-gro-forwarding off"), both);

        String udp = ReceiveOffloadCheck.describe("eth1", List.of("rx-gro-list"));
        assertTrue(udp.contains("merges received UDP datagrams (rx-gro-list)"), udp);
    }
}
