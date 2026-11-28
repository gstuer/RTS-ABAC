package com.gstuer.casc.common.serialization;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessDecisionVerdict;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.LongAttribute;
import com.gstuer.casc.common.attribute.PolicyAttribute;
import com.gstuer.casc.common.attribute.StringAttribute;
import com.gstuer.casc.common.cryptography.DigitalSignature;
import com.gstuer.casc.common.cryptography.EncodedKey;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AccessDecisionMessage;
import com.gstuer.casc.common.message.AccessRequestMessage;
import com.gstuer.casc.common.message.AccessVerificationMessage;
import com.gstuer.casc.common.message.AccessVerificationRequestMessage;
import com.gstuer.casc.common.message.AttributeExchangeMessage;
import com.gstuer.casc.common.message.AttributeExchangeRequestMessage;
import com.gstuer.casc.common.message.KeyExchangeMessage;
import com.gstuer.casc.common.message.KeyExchangeRequestMessage;
import com.gstuer.casc.common.message.PayloadExchangeMessage;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.pattern.EthernetPattern;
import com.gstuer.casc.common.pattern.IpPattern;
import com.gstuer.casc.common.pattern.PatternFactory;
import com.gstuer.casc.common.pattern.UdpPattern;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV4Rfc1349Tos;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpV4TosPrecedence;
import org.pcap4j.packet.namednumber.IpV4TosTos;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.UdpPort;
import org.pcap4j.util.MacAddress;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

public class JsonProcessorTest {
    @Test
    public void testSerializationAndDeserializationOfPayloadExchangeMessage() throws UnknownHostException, SerializationException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        Packet packet = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:00:00:00:00:00"))
                .dstAddr(MacAddress.getByName("ff:ff:ff:ff:ff:ff"))
                .type(EtherType.ARP)
                .paddingAtBuild(true)
                .build();
        DigitalSignature signature = new DigitalSignature(new byte[32], "test");
        PayloadExchangeMessage message = new PayloadExchangeMessage(source, destination, signature, packet);

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        PayloadExchangeMessage deserialMessage = (PayloadExchangeMessage) jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialMessage);
        assertEquals(message, deserialMessage);
    }

    @Test
    public void testSerializationAndDeserializationOfKeyExchangeRequestMessageWithSignature() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        DigitalSignature signature = new DigitalSignature(new byte[32], "test");
        String algorithmIdentifier = "ALGORITHM";
        KeyExchangeRequestMessage message = new KeyExchangeRequestMessage(source, destination, signature, algorithmIdentifier);

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        KeyExchangeRequestMessage deserialMessage = (KeyExchangeRequestMessage) jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialMessage);
        assertEquals(message, deserialMessage);
    }

    @Test
    public void testSerializationAndDeserializationOfKeyExchangeRequestMessageWithoutSignature() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        String algorithmIdentifier = "ALGORITHM";
        KeyExchangeRequestMessage message = new KeyExchangeRequestMessage(source, destination, null, algorithmIdentifier);

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        KeyExchangeRequestMessage deserialMessage = (KeyExchangeRequestMessage) jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialMessage);
        assertEquals(message, deserialMessage);
    }

    @Test
    public void testSerializationAndDeserializationOfKeyExchangeMessage() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        DigitalSignature signature = new DigitalSignature(new byte[32], "test");
        EncodedKey encodedKey = new EncodedKey("ALGORITHM", new byte[32]);
        KeyExchangeMessage message = new KeyExchangeMessage(source, destination, signature, encodedKey);

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        KeyExchangeMessage deserialMessage = (KeyExchangeMessage) jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialMessage);
        assertEquals(message, deserialMessage);
    }

    @Test
    public void testSerializationAndDeserializationOfAccessRequestPattern() throws UnknownHostException, SerializationException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        EthernetPacket packet = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:00:00:00:00:00"))
                .dstAddr(MacAddress.getByName("ff:ff:ff:ff:ff:ff"))
                .type(EtherType.IPV4)
                .paddingAtBuild(true)
                .payloadBuilder(new IpV4Packet.Builder()
                        .version(IpVersion.IPV4)
                        .tos(new IpV4Rfc1349Tos.Builder()
                                .precedence(IpV4TosPrecedence.ROUTINE)
                                .tos(IpV4TosTos.DEFAULT)
                                .build())
                        .srcAddr((Inet4Address) Inet4Address.getByName("192.168.0.50"))
                        .dstAddr((Inet4Address) Inet4Address.getByName("192.168.0.51"))
                        .protocol(IpNumber.UDP)
                        .payloadBuilder(new UdpPacket.Builder()
                                .srcAddr(Inet4Address.getByName("192.168.0.50"))
                                .srcPort(new UdpPort((short) 10001, "SABAAC"))
                                .dstAddr(Inet4Address.getByName("192.168.0.51"))
                                .dstPort(new UdpPort((short) 10000, "SABAAC"))
                        ))
                .build();

        // Execution
        AccessRequestPattern pattern = PatternFactory.derivePatternFrom(packet);
        byte[] serialPattern = jsonProcessor.serialize(pattern);
        UdpPattern udpPattern = (UdpPattern) jsonProcessor.deserialize(serialPattern, AccessRequestPattern.class);
        IpPattern ipPattern = (IpPattern) udpPattern.getEnclosedPattern();
        EthernetPattern ethernetPattern = (EthernetPattern) ipPattern.getEnclosedPattern();

        // Assertion
        assertEquals(pattern, udpPattern);
        assertTrue(udpPattern.equalsIsolated(pattern));
        assertTrue(ipPattern.equalsIsolated(pattern.getEnclosedPattern()));
        assertTrue(ethernetPattern.equalsIsolated(pattern.getEnclosedPattern().getEnclosedPattern()));
    }

    @Test
    public void testSerializationAndDeserializationOfAccessDecision() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        AccessRequestPattern pattern = new UdpPattern(10000, 10001, null);
        InetAddress address = InetAddress.getByName("127.0.0.1");
        AccessDecision.Action action = AccessDecision.Action.GRANT;
        Instant validUntilNow = Instant.now();
        AccessDecision accessDecision = new AccessDecision(pattern, action, address, validUntilNow);

        // Execution
        byte[] serial = jsonProcessor.serialize(accessDecision);
        AccessDecision deserialized = jsonProcessor.deserialize(serial, AccessDecision.class);

        // Assertion
        assertNotNull(deserialized);
        assertEquals(pattern, deserialized.getPattern());
        assertEquals(Set.of(address), deserialized.getNextHops());
        assertEquals(action, deserialized.getAction());
        assertEquals(validUntilNow, deserialized.getValidUntil());
    }

    /**
     * A session initialization transmits one or multiple access decisions, each of which may permit several
     * recipients and may state that its policy is not applicable. The wire format has to preserve all of it, as a
     * PEP resolves the transmitted decisions for the individual data frame.
     */
    @Test
    public void testSerializationAndDeserializationOfSessionInitializationWithSeveralDecisions()
            throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        AccessRequestPattern pattern = new UdpPattern(10000, 10001, null);
        InetAddress firstNextHop = InetAddress.getByName("127.0.0.1");
        InetAddress secondNextHop = InetAddress.getByName("127.0.0.2");
        Instant validUntil = Instant.now();
        AccessDecision grant = new AccessDecision(pattern, AccessDecision.Action.GRANT,
                Set.of(firstNextHop, secondNextHop), validUntil);
        AccessDecision nonApplicable = new AccessDecision(pattern, AccessDecision.Action.NOTAPPLICABLE, Set.of(),
                validUntil);
        DigitalSignature signature = new DigitalSignature(new byte[]{1, 2, 3, 4}, "test");
        AccessDecisionMessage message = new AccessDecisionMessage(firstNextHop, signature, pattern,
                List.of(grant, nonApplicable));

        // Execution
        byte[] serial = jsonProcessor.serialize(message);
        AccessDecisionMessage deserialized = (AccessDecisionMessage) jsonProcessor.deserialize(serial,
                AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialized);
        assertEquals(message, deserialized);
        assertEquals(2, deserialized.getPayload().size());
        assertEquals(Set.of(firstNextHop, secondNextHop), deserialized.getPayload().get(0).getNextHops());
        assertFalse(deserialized.getPayload().get(1).isApplicable());
        assertArrayEquals(message.getSigningData(), deserialized.getSigningData(),
                "The signing data has to be reproducible from the deserialized message.");
    }

    /**
     * The signature of a session initialization covers the access request it answers, as a PEP releases the data frames
     * of a flow on its basis.
     */
    @Test
    public void testSigningDataOfSessionInitializationCoversTheRequestPattern() throws Exception {
        AccessRequestPattern pattern = new UdpPattern(10000, 10001, null);
        AccessRequestPattern otherPattern = new UdpPattern(10000, 10002, null);
        InetAddress address = InetAddress.getByName("127.0.0.1");
        AccessDecision decision = new AccessDecision(pattern, AccessDecision.Action.GRANT, address, Instant.now());

        byte[] signingData = new AccessDecisionMessage(address, null, pattern, List.of(decision)).getSigningData();
        byte[] otherSigningData = new AccessDecisionMessage(address, null, otherPattern, List.of(decision))
                .getSigningData();

        assertFalse(java.util.Arrays.equals(signingData, otherSigningData));
    }

    /**
     * A verification request and its response are signed together with the flow they concern, as a verdict on a set
     * of decisions that is complete for one flow must not be presented as a verdict for another flow.
     */
    @Test
    public void testSigningDataOfVerificationMessagesCoversTheRequestPattern() throws Exception {
        AccessRequestPattern pattern = new UdpPattern(10000, 10001, null);
        AccessRequestPattern otherPattern = new UdpPattern(10000, 10002, null);
        InetAddress address = InetAddress.getByName("127.0.0.1");
        AccessDecision decision = new AccessDecision(pattern, AccessDecision.Action.GRANT, address, Instant.now());
        AccessDecisionVerdict verdict = new AccessDecisionVerdict(decision, true, Instant.now());

        assertFalse(java.util.Arrays.equals(
                new AccessVerificationRequestMessage(address, null, pattern, List.of(decision)).getSigningData(),
                new AccessVerificationRequestMessage(address, null, otherPattern, List.of(decision)).getSigningData()));
        assertFalse(java.util.Arrays.equals(
                new AccessVerificationMessage(address, null, pattern, List.of(verdict)).getSigningData(),
                new AccessVerificationMessage(address, null, otherPattern, List.of(verdict)).getSigningData()));
    }

    @Test
    public void testSerializationAndDeserializationOfAccessDecisionMessage() throws SerializationException, UnknownHostException {
        // Test data
        //// Construct access decision
        JsonProcessor jsonProcessor = new JsonProcessor();
        AccessRequestPattern pattern = new UdpPattern(10000, 10001, null);
        InetAddress address = InetAddress.getByName("127.0.0.1");
        AccessDecision.Action action = AccessDecision.Action.GRANT;
        Instant validUntilNow = Instant.now();
        AccessDecision accessDecision = new AccessDecision(pattern, action, address, validUntilNow);

        //// Construct message
        DigitalSignature signature = new DigitalSignature(new byte[]{1, 2, 3, 4}, "test");
        AccessDecisionMessage message = new AccessDecisionMessage(address, signature, pattern, List.of(accessDecision));

        // Execution
        byte[] serial = jsonProcessor.serialize(message);
        AccessDecisionMessage deserialized = (AccessDecisionMessage) jsonProcessor.deserialize(serial, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialized);
        assertEquals(message, deserialized);
        assertEquals(pattern, deserialized.getRequestPattern());
    }

    @Test
    public void testSerializationAndDeserializationOfAccessRequestMessage() throws SerializationException, UnknownHostException {
        // Test data
        //// Construct access decision
        JsonProcessor jsonProcessor = new JsonProcessor();
        AccessRequestPattern pattern = new UdpPattern(10000, 10001, null);
        InetAddress address = InetAddress.getByName("127.0.0.1");

        //// Construct message
        DigitalSignature signature = new DigitalSignature(new byte[]{1, 2, 3, 4}, "test");
        AccessRequestMessage message = new AccessRequestMessage(address, signature, pattern);

        // Execution
        byte[] serial = jsonProcessor.serialize(message);
        AccessRequestMessage deserialized = (AccessRequestMessage) jsonProcessor.deserialize(serial, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialized);
        assertEquals(message, deserialized);
    }

    @Test
    public void testSerializationAndDeserializationOfAttributeExchangeRequestMessage() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        DigitalSignature signature = new DigitalSignature(new byte[32], "test");
        Set<AttributeIdentifier> attributeIdentifiers = Set.of(
                new AttributeIdentifier("ID_1", source),
                new AttributeIdentifier("ID_2", source),
                new AttributeIdentifier("ID_3", source)
        );
        AttributeExchangeRequestMessage message = new AttributeExchangeRequestMessage(source, destination, signature, attributeIdentifiers);

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        AttributeExchangeRequestMessage deserialMessage = (AttributeExchangeRequestMessage) jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialMessage);
        assertEquals(message, deserialMessage);
    }

    @Test
    public void testSerializationAndDeserializationOfAttributeExchangeMessage() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        DigitalSignature signature = new DigitalSignature(new byte[32], "test");

        Instant now = Instant.now();
        Set<PolicyAttribute<?>> attributes = Set.of(
                new LongAttribute(new AttributeIdentifier("Long 1", source), now, Duration.ofSeconds(60), 1234L),
                new LongAttribute(new AttributeIdentifier("Long 2", source), now, Duration.ofSeconds(100), 5678L),
                new StringAttribute(new AttributeIdentifier("String 1", source), now, Duration.ofSeconds(60), "String"),
                new LongAttribute(new AttributeIdentifier("Long 3", source), now, Duration.ofSeconds(0), 0L)
        );
        AttributeExchangeMessage message = new AttributeExchangeMessage(source, destination, signature, attributes);

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        AttributeExchangeMessage deserialMessage = (AttributeExchangeMessage) jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertion
        assertNotNull(deserialMessage);
        assertEquals(message, deserialMessage);
    }

    /**
     * An AASP publishes attributes whose value is read from a source on every refresh, i.e. attributes that hold a
     * value supplier. Such an attribute has to survive the wire format, as it is what an AASP serves to the PDPs.
     */
    @Test
    public void testSerializationAndDeserializationOfPublishedAttribute() throws SerializationException,
            UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress provider = InetAddress.getByName("127.0.0.1");
        AttributeIdentifier identifier = new AttributeIdentifier("intruded", provider);
        PolicyAttribute<?> attribute = LongAttribute.createFromData(identifier, Duration.ofSeconds(5), () -> "1");
        DigitalSignature signature = new DigitalSignature(new byte[]{1, 2, 3, 4}, "test");
        AttributeExchangeMessage message = new AttributeExchangeMessage(provider, signature, Set.of(attribute));

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        AccessControlMessage<?> deserialMessage = jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertions
        AttributeExchangeMessage exchangeMessage = assertInstanceOf(AttributeExchangeMessage.class, deserialMessage);
        assertEquals(1, exchangeMessage.getPayload().size());
        PolicyAttribute<?> deserialAttribute = exchangeMessage.getPayload().iterator().next();
        assertEquals(identifier, deserialAttribute.getIdentifier(),
                "The identifier determines which attribute request the value satisfies.");
        assertEquals(1L, deserialAttribute.getValue());
        assertArrayEquals(attribute.getSigningData(), deserialAttribute.getSigningData());
    }

    @Test
    public void testSerializationAndDeserializationOfAccessVerificationRequestMessage() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        DigitalSignature signature = new DigitalSignature(new byte[32], "test");
        AccessRequestPattern pattern = new EthernetPattern(MacAddress.getByName("00:00:00:00:00:00"),
                MacAddress.getByName("ff:ff:ff:ff:ff:ff"), EtherType.IPV4);
        AccessDecision decision = new AccessDecision(pattern, AccessDecision.Action.GRANT,
                InetAddress.getByName("127.0.0.4"), Instant.now().plus(Duration.ofSeconds(60)));
        AccessVerificationRequestMessage message = new AccessVerificationRequestMessage(source, destination, signature,
                pattern, List.of(decision));

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        AccessControlMessage<?> deserialMessage = jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertions
        assertNotNull(deserialMessage);
        assertInstanceOf(AccessVerificationRequestMessage.class, deserialMessage);
        assertEquals(message, deserialMessage);
        assertEquals(pattern, ((AccessVerificationRequestMessage) deserialMessage).getRequestPattern());
    }

    @Test
    public void testSerializationAndDeserializationOfAccessVerificationMessage() throws SerializationException, UnknownHostException {
        // Test data
        JsonProcessor jsonProcessor = new JsonProcessor();
        InetAddress source = InetAddress.getByName("127.0.0.1");
        InetAddress destination = InetAddress.getByName("localhost");
        InetAddress nextHop = InetAddress.getByName("127.0.0.4");
        DigitalSignature signature = new DigitalSignature(new byte[32], "test");
        AccessRequestPattern pattern = new EthernetPattern(MacAddress.getByName("00:00:00:00:00:00"),
                MacAddress.getByName("ff:ff:ff:ff:ff:ff"), EtherType.IPV4);
        AccessDecision decision = new AccessDecision(pattern, AccessDecision.Action.GRANT, nextHop,
                Instant.now().plus(Duration.ofSeconds(60)));
        AccessDecisionVerdict confirmation = new AccessDecisionVerdict(decision, true, Instant.now().plusSeconds(30));
        AccessDecisionVerdict rejection = new AccessDecisionVerdict(new AccessDecision(pattern,
                AccessDecision.Action.DENY, Set.of(), Instant.now().plusSeconds(60)), false,
                Instant.now().plusSeconds(45));
        AccessVerificationMessage message = new AccessVerificationMessage(source, destination, signature, pattern,
                List.of(confirmation, rejection));

        // Execution
        byte[] serialMessage = jsonProcessor.serialize(message);
        AccessControlMessage<?> deserialMessage = jsonProcessor.deserialize(serialMessage, AccessControlMessage.class);

        // Assertions
        assertNotNull(deserialMessage);
        assertInstanceOf(AccessVerificationMessage.class, deserialMessage);
        assertEquals(message, deserialMessage);
        //// The verdict of each submitted decision has to survive the wire format, as a PEP assigns the verdicts to
        //// the decisions of its session initialization and retains them until they expire.
        AccessVerificationMessage deserialized = (AccessVerificationMessage) deserialMessage;
        assertEquals(pattern, deserialized.getRequestPattern());
        assertTrue(deserialized.getPayload().get(0).isVerified());
        assertFalse(deserialized.getPayload().get(1).isVerified());
        assertEquals(decision, deserialized.getPayload().get(0).getDecision());
        assertArrayEquals(message.getSigningData(), deserialized.getSigningData());
    }
}
