package com.gstuer.casc.pep.access;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.cryptography.EncodedKey;
import com.gstuer.casc.common.cryptography.NoOperationAuthenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AccessDecisionMessage;
import com.gstuer.casc.common.message.AccessRequestMessage;
import com.gstuer.casc.common.message.KeyExchangeMessage;
import com.gstuer.casc.common.message.PayloadExchangeMessage;
import com.gstuer.casc.common.pattern.PatternFactory;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.util.MacAddress;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how a PEP separates its control messages from the data frames it forwards.
 */
public class AccessControllerTest {
    private static final long TIMEOUT_SECONDS = 5;

    /**
     * The payload egress is bounded, so that a backlog of data frames neither delays the subsequent data frames beyond
     * their use nor overloads the receiving PEP when it is drained. A data frame exceeding the bound is rejected
     * without holding the thread that receives the data frames.
     */
    @Test
    public void testPayloadEgressIsBounded() {
        BlockingQueue<AccessControlMessage<?>> payloadEgress = AccessController.constructPayloadEgress();

        assertTrue(payloadEgress.remainingCapacity() <= 256, "The backlog corresponds to at most 64 ms at 4000 frames/s.");
    }

    /**
     * A data frame that exceeds a full payload egress is dropped and counted, as the loss would otherwise not be
     * attributable, and it does not hold the thread that receives the data frames.
     */
    @Test
    public void testFrameExceedingTheBacklogIsCounted() throws Exception {
        InetAddress scope = InetAddress.getByName("127.0.0.1");
        InetAddress authority = InetAddress.getByName("127.0.0.2");
        InetAddress nextHop = InetAddress.getByName("127.0.0.4");
        BlockingQueue<AccessControlMessage<?>> messageEgress = new LinkedBlockingQueue<>();
        AccessController controller = new AccessController(messageEgress, new LinkedBlockingQueue<>(1),
                new LinkedBlockingQueue<>(), authority, scope, authority, new NoOperationAuthenticator());
        Packet packet = new EthernetPacket.Builder().srcAddr(MacAddress.getByName("00:00:00:00:00:00"))
                .dstAddr(MacAddress.getByName("ff:ff:ff:ff:ff:ff")).type(EtherType.IPV4).paddingAtBuild(true).build();
        NoOperationAuthenticator remote = new NoOperationAuthenticator();
        remote.initializeKeyPair();
        controller.handleIncomingRequest(new KeyExchangeMessage(authority, scope, null,
                new EncodedKey(NoOperationAuthenticator.ALGORITHM_IDENTIFIER,
                        remote.getVerificationKey().getEncoded())).sign(remote));
        messageEgress.clear();
        controller.handleOutgoingRequest(packet);
        assertInstanceOf(AccessRequestMessage.class, messageEgress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        AccessDecision decision = new AccessDecision(PatternFactory.derivePatternFrom(packet),
                AccessDecision.Action.GRANT, nextHop, Instant.now().plusSeconds(60));
        controller.handleIncomingRequest(new AccessDecisionMessage(authority, scope, null,
                PatternFactory.derivePatternFrom(packet), List.of(decision)).sign(remote));

        for (long deadline = System.currentTimeMillis() + 5000;
             controller.getDroppedMessageCount() == 0 && System.currentTimeMillis() < deadline; ) {
            controller.handleOutgoingRequest(packet);
            Thread.sleep(10);
        }

        assertTrue(controller.getDroppedMessageCount() > 0, "A frame exceeding the bound has to be counted.");
        controller.close();
    }

    /**
     * Payload exchange messages leave a PEP through an egress of their own. An access request sharing their queue
     * would await a backlog of data frames, so that the access decisions of those data frames would expire before
     * their renewal reaches the PDP.
     */
    @Test
    public void testPayloadAndControlMessagesUseSeparateEgresses() throws Exception {
        InetAddress scope = InetAddress.getByName("127.0.0.1");
        InetAddress authority = InetAddress.getByName("127.0.0.2");
        InetAddress nextHop = InetAddress.getByName("127.0.0.4");
        BlockingQueue<AccessControlMessage<?>> messageEgress = new LinkedBlockingQueue<>();
        BlockingQueue<AccessControlMessage<?>> payloadEgress = new LinkedBlockingQueue<>();
        AccessController controller = new AccessController(messageEgress, payloadEgress, new LinkedBlockingQueue<>(),
                authority, scope, authority, new NoOperationAuthenticator());
        Packet packet = new EthernetPacket.Builder().srcAddr(MacAddress.getByName("00:00:00:00:00:00"))
                .dstAddr(MacAddress.getByName("ff:ff:ff:ff:ff:ff")).type(EtherType.IPV4).paddingAtBuild(true).build();
        NoOperationAuthenticator remote = new NoOperationAuthenticator();
        remote.initializeKeyPair();
        controller.handleIncomingRequest(new KeyExchangeMessage(authority, scope, null,
                new EncodedKey(NoOperationAuthenticator.ALGORITHM_IDENTIFIER,
                        remote.getVerificationKey().getEncoded())).sign(remote));
        messageEgress.clear();

        controller.handleOutgoingRequest(packet);
        assertInstanceOf(AccessRequestMessage.class, messageEgress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));

        AccessDecision decision = new AccessDecision(PatternFactory.derivePatternFrom(packet),
                AccessDecision.Action.GRANT, nextHop, Instant.now().plusSeconds(60));
        controller.handleIncomingRequest(new AccessDecisionMessage(authority, scope, null,
                PatternFactory.derivePatternFrom(packet), List.of(decision))
                .sign(remote));

        AccessControlMessage<?> payloadMessage = payloadEgress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        assertNotNull(payloadMessage, "The data frame has to be forwarded through the payload egress.");
        assertInstanceOf(PayloadExchangeMessage.class, payloadMessage);
        assertEquals(nextHop, payloadMessage.getDestination());
        assertTrue(messageEgress.isEmpty(), "The control egress must not carry the data frame.");
        controller.close();
    }
}
