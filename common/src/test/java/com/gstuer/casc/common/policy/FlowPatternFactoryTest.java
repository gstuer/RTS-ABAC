package com.gstuer.casc.common.policy;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.gstuer.casc.common.DecisionResolver;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.pattern.EthernetPattern;
import com.gstuer.casc.common.pattern.IpPattern;
import com.gstuer.casc.common.pattern.TcpPattern;
import com.gstuer.casc.common.pattern.UdpPattern;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.util.MacAddress;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how the flow pattern of a policy is read and which data frames it matches. The frames are represented by fully
 * specified access request patterns, as a DEP derives them from a data frame.
 */
public class FlowPatternFactoryTest {
    private static final MacAddress SOURCE = MacAddress.getByName("2c:cf:67:a8:51:24");
    private static final MacAddress DESTINATION = MacAddress.getByName("2c:cf:67:a8:51:7e");

    /**
     * The flow pattern of the MMS policy of the running example constrains the destination port of a TCP segment, while
     * the source port of the client differs per connection. It therefore matches each connection to port 102.
     */
    @Test
    public void testPatternWithUnconstrainedFieldsMatchesTheFramesOfTheRunningExample() throws Exception {
        AccessRequestPattern pattern = read("""
                {"type": "ethernet", "source": "2c:cf:67:a8:51:24", "destination": "2c:cf:67:a8:51:7e",
                 "enclosed": {"type": "ipv4", "enclosed": {"type": "tcp", "destinationPort": 102}}}
                """);

        assertTrue(tcpFrame(50000, 102).contains(pattern));
        assertTrue(tcpFrame(50001, 102).contains(pattern));
        assertFalse(tcpFrame(50000, 103).contains(pattern), "Another destination port must not match.");
        assertFalse(tcpFrame(102, 50000).contains(pattern), "The source port must not be mistaken for it.");
        assertFalse(udpFrame(50000, 102).contains(pattern), "Another transport protocol must not match.");
    }

    /**
     * A transport layer stated directly above an Ethernet layer leaves the IP layer in between unconstrained, as a data
     * frame always contains that layer and the pattern would otherwise never match.
     */
    @Test
    public void testIpLayerIsUnconstrainedIfItIsOmitted() throws Exception {
        AccessRequestPattern pattern = read("""
                {"type": "ethernet", "source": "2c:cf:67:a8:51:24", "enclosed": {"type": "udp", "destinationPort": 5000}}
                """);

        assertTrue(udpFrame(40000, 5000).contains(pattern));
        assertFalse(udpFrame(40000, 5001).contains(pattern));
    }

    /**
     * A flow pattern may start at a higher protocol layer, as it does not have to constrain link-layer addresses.
     */
    @Test
    public void testPatternMayStartAtAHigherLayer() throws Exception {
        assertTrue(tcpFrame(1, 102).contains(read("{\"type\": \"tcp\", \"destinationPort\": 102}")));
        assertTrue(tcpFrame(1, 102).contains(read("{\"type\": \"ipv4\", \"source\": \"10.0.0.1\"}")));
        assertFalse(tcpFrame(1, 102).contains(read("{\"type\": \"ipv4\", \"source\": \"10.0.0.2\"}")));
    }

    /**
     * An Ethernet pattern of the process bus constrains an EtherType, whereas a pattern that leaves it unconstrained
     * matches every EtherType.
     */
    @Test
    public void testEtherTypeIsMatched() {
        EthernetPattern svFrame = new EthernetPattern(SOURCE, DESTINATION, EtherType.getInstance((short) 0x88BA));

        assertTrue(svFrame.contains(read("{\"type\": \"ethernet\", \"etherType\": \"0x88BA\"}")));
        assertFalse(svFrame.contains(read("{\"type\": \"ethernet\", \"etherType\": \"0x88B8\"}")));
        assertTrue(svFrame.contains(read("{\"type\": \"ethernet\"}")));
    }

    /**
     * A pattern constraining more fields is more specific, so that the conflict resolution of a DEP selects it. Two
     * patterns that each constrain another field are conflicting, as neither of them is more specific.
     */
    @Test
    public void testSpecificityFollowsTheConstrainedFields() {
        AccessRequestPattern general = read("{\"type\": \"tcp\", \"destinationPort\": 102}");
        AccessRequestPattern specific = read("{\"type\": \"tcp\", \"sourcePort\": 5, \"destinationPort\": 102}");
        AccessRequestPattern other = read("{\"type\": \"tcp\", \"sourcePort\": 5}");

        assertTrue(DecisionResolver.isMoreSpecific(specific, general));
        assertFalse(DecisionResolver.isMoreSpecific(general, specific));
        assertFalse(DecisionResolver.isMoreSpecific(general, other));
        assertFalse(DecisionResolver.isMoreSpecific(other, general));

        AccessRequestPattern anyIp = read("{\"type\": \"ipv4\", \"source\": \"10.0.0.1\"}");
        AccessRequestPattern specificIp = read("{\"type\": \"ipv4\", \"source\": \"10.0.0.1\", \"destination\": \"10.0.0.2\"}");
        assertTrue(DecisionResolver.isMoreSpecific(specificIp, anyIp));
        assertFalse(DecisionResolver.isMoreSpecific(anyIp, specificIp));
        AccessRequestPattern anyEthernet = read("{\"type\": \"ethernet\"}");
        AccessRequestPattern specificEthernet = read("{\"type\": \"ethernet\", \"etherType\": \"0x88BA\"}");
        assertTrue(DecisionResolver.isMoreSpecific(specificEthernet, anyEthernet));
        assertFalse(DecisionResolver.isMoreSpecific(anyEthernet, specificEthernet));
    }

    /**
     * Two patterns that constrain different fields are signed differently, also if the fields are of an equal type and
     * hold an equal value, as a signature would otherwise cover both of them.
     */
    @Test
    public void testSigningDataDistinguishesUnconstrainedFields() {
        byte[] sourceOnly = read("{\"type\": \"ipv4\", \"source\": \"10.0.0.1\"}").getSigningData();
        byte[] destinationOnly = read("{\"type\": \"ipv4\", \"destination\": \"10.0.0.1\"}").getSigningData();
        byte[] sourceMac = read("{\"type\": \"ethernet\", \"source\": \"2c:cf:67:a8:51:24\"}").getSigningData();
        byte[] destinationMac = read("{\"type\": \"ethernet\", \"destination\": \"2c:cf:67:a8:51:24\"}").getSigningData();

        assertFalse(Arrays.equals(sourceOnly, destinationOnly));
        assertFalse(Arrays.equals(sourceMac, destinationMac));
    }

    /**
     * A misspelled constraint is rejected, as the field would otherwise be unconstrained and the policy would silently
     * apply to a wider flow than intended. An impossible layering is rejected as well, as it would never match.
     */
    @Test
    public void testInvalidPatternsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> read("{\"type\": \"tcp\", \"destinationport\": 102}"));
        assertThrows(IllegalArgumentException.class, () -> read("{\"type\": \"tcp\", \"destinationPort\": 70000}"));
        assertThrows(IllegalArgumentException.class, () -> read("{\"type\": \"sctp\"}"));
        assertThrows(IllegalArgumentException.class, () -> read("{\"destinationPort\": 102}"));
        assertThrows(IllegalArgumentException.class, () -> read("{\"type\": \"ethernet\", \"source\": \"nonsense\"}"));
        assertThrows(IllegalArgumentException.class,
                () -> read("{\"type\": \"ipv4\", \"enclosed\": {\"type\": \"ethernet\"}}"));
        assertThrows(IllegalArgumentException.class,
                () -> read("{\"type\": \"udp\", \"enclosed\": {\"type\": \"tcp\"}}"));
    }

    private static AccessRequestPattern read(String json) {
        JsonObject flow = JsonParser.parseString(json).getAsJsonObject();
        return FlowPatternFactory.createFrom(flow);
    }

    private static AccessRequestPattern tcpFrame(int sourcePort, int destinationPort) throws UnknownHostException {
        return new TcpPattern(sourcePort, destinationPort, ipLayer(IpNumber.TCP));
    }

    private static AccessRequestPattern udpFrame(int sourcePort, int destinationPort) throws UnknownHostException {
        return new UdpPattern(sourcePort, destinationPort, ipLayer(IpNumber.UDP));
    }

    private static AccessRequestPattern ipLayer(IpNumber protocol) throws UnknownHostException {
        return new IpPattern(InetAddress.getByName("10.0.0.1"), InetAddress.getByName("10.0.0.2"), protocol,
                new EthernetPattern(SOURCE, DESTINATION, EtherType.IPV4));
    }
}
