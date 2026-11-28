package com.gstuer.casc.pdp;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.cryptography.NoOperationAuthenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AttributeExchangeRequestMessage;
import com.gstuer.casc.common.message.PolicyExchangeAcknowledgementMessage;
import com.gstuer.casc.common.message.PolicyExchangeMessage;
import com.gstuer.casc.common.message.PolicyExchangeRequestMessage;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.pattern.EthernetPattern;
import com.gstuer.casc.common.policy.PolicyDefinition;
import com.gstuer.casc.common.policy.PolicyExchange;
import com.gstuer.casc.common.policy.PolicyExchangeAcknowledgement;
import com.gstuer.casc.common.serialization.JsonProcessor;
import com.gstuer.casc.pdp.attribute.AttributeSubscriber;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.util.MacAddress;

import java.net.InetAddress;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how a PDP obtains its access control policies from a PASP.
 */
public class PolicySubscriberTest {
    private static final long TIMEOUT_SECONDS = 5;
    private static final String SOURCE_MAC = "2c:cf:67:a8:51:24";

    private InetAddress pasp;
    private InetAddress pdp;
    private InetAddress nextHop;
    private BlockingQueue<AccessControlMessage<?>> egress;
    private EvaluationManager evaluationManager;
    private AttributeSubscriber attributeSubscriber;
    private PolicySubscriber subscriber;
    private AccessRequestPattern frame;

    @BeforeEach
    public void setUp() throws Exception {
        this.pasp = InetAddress.getByName("127.0.0.100");
        this.pdp = InetAddress.getByName("127.0.0.64");
        this.nextHop = InetAddress.getByName("192.168.0.61");
        this.egress = new LinkedBlockingQueue<>();
        AuthenticationClient client = new AuthenticationClient(this.pdp, new NoOperationAuthenticator(), this.egress);
        this.attributeSubscriber = new AttributeSubscriber(client, this.egress);
        this.evaluationManager = new EvaluationManager(this.attributeSubscriber);
        this.subscriber = new PolicySubscriber(this.pasp, client, this.egress, this.evaluationManager);
        this.frame = new EthernetPattern(MacAddress.getByName(SOURCE_MAC), MacAddress.getByName("ff:ff:ff:ff:ff:ff"),
                EtherType.IPV4);
    }

    /**
     * A PDP requests its policies repeatedly until a complete policy exchange answers it, so that a PDP and a PASP can be
     * started in any order, and it stops requesting afterwards.
     */
    @Test
    public void testPoliciesAreRequestedUntilACompleteExchangeArrives() throws Exception {
        this.subscriber.requestPolicies();
        assertInstanceOf(PolicyExchangeRequestMessage.class, this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        assertInstanceOf(PolicyExchangeRequestMessage.class, this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));

        this.subscriber.processVerifiedMessage(this.exchange(1, 0, 1, true, List.of(policy("a", "PT60S")), List.of()));
        assertInstanceOf(PolicyExchangeAcknowledgementMessage.class, this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        this.egress.clear();

        Thread.sleep(1500);
        assertTrue(this.egress.isEmpty() || this.egress.stream().noneMatch(PolicyExchangeRequestMessage.class::isInstance));
    }

    /**
     * The request is not repeated while the parts of an exchange arrive, as each request makes the PASP restart the
     * complete exchange, which a large policy set would otherwise never complete. A stalled exchange is requested anew.
     */
    @Test
    public void testRequestPausesWhileAnExchangeProgresses() throws Exception {
        this.subscriber.requestPolicies();
        assertInstanceOf(PolicyExchangeRequestMessage.class, this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));

        // Parts of a long exchange arrive for three request periods, so that no further request must be sent
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(3000);
        for (int part = 0; System.nanoTime() < end; part++) {
            this.subscriber.processVerifiedMessage(this.exchange(1, part, 1000, true, List.of(), List.of()));
            Thread.sleep(100);
        }
        assertTrue(this.egress.stream().noneMatch(PolicyExchangeRequestMessage.class::isInstance),
                "A progressing exchange must not be restarted by a repeated request.");

        // The exchange stalls, so that the PDP requests it anew
        this.egress.clear();
        assertInstanceOf(PolicyExchangeRequestMessage.class, this.pollIgnoringAcknowledgements(),
                "A stalled exchange has to be requested anew.");
    }

    /**
     * A complete policy exchange replaces the policy set of a PDP, so that a policy it does not state is removed, and a
     * policy it does state takes effect.
     */
    @Test
    public void testCompleteExchangeReplacesThePolicySet() throws Exception {
        this.subscriber.processVerifiedMessage(this.exchange(1, 0, 1, true, List.of(policy("old", "PT60S")), List.of()));
        assertTrue(this.getDecision().isGranting());

        this.subscriber.processVerifiedMessage(this.exchange(2, 0, 1, true, List.of(), List.of()));

        assertTrue(this.getDecision().isDenying(), "A flow without a policy is denied by the default access decision.");
    }

    /**
     * An incremental policy exchange creates, modifies, and removes single policies and leaves the others in place.
     */
    @Test
    public void testIncrementalExchangeChangesSinglePolicies() throws Exception {
        this.subscriber.processVerifiedMessage(this.exchange(1, 0, 1, true, List.of(policy("a", "PT60S"),
                denyingPolicy("b")), List.of()));
        assertEquals(2, this.evaluationManager.getDecisions(this.frame).size());

        this.subscriber.processVerifiedMessage(this.exchange(2, 0, 1, false, List.of(), List.of("b")));

        List<AccessDecision> decisions = this.evaluationManager.getDecisions(this.frame);
        assertEquals(1, decisions.size());
        assertTrue(decisions.get(0).isGranting());
    }

    /**
     * A policy exchange takes effect as a whole once all of its parts are received, as a partial policy set could grant a
     * flow that a part yet to arrive excludes.
     */
    @Test
    public void testExchangeTakesEffectOnceAllPartsAreReceived() throws Exception {
        this.subscriber.processVerifiedMessage(this.exchange(1, 1, 2, true, List.of(policy("a", "PT60S")), List.of()));
        assertTrue(this.getDecision().isDenying(), "A part must not take effect on its own.");

        this.subscriber.processVerifiedMessage(this.exchange(1, 0, 2, true, List.of(denyingPolicy("b")), List.of()));

        assertEquals(2, this.evaluationManager.getDecisions(this.frame).size());
    }

    /**
     * Every part is acknowledged, also a repeated one whose acknowledgement was lost, but it takes effect only once.
     */
    @Test
    public void testRepeatedPartIsAcknowledgedAndHasNoFurtherEffect() throws Exception {
        PolicyExchangeMessage message = this.exchange(5, 0, 1, true, List.of(policy("a", "PT60S")), List.of());
        this.subscriber.processVerifiedMessage(message);
        PolicyExchangeAcknowledgementMessage acknowledgement = assertInstanceOf(PolicyExchangeAcknowledgementMessage.class,
                this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        assertEquals(new PolicyExchangeAcknowledgement(5, 0), acknowledgement.getPayload());
        assertEquals(this.pasp, acknowledgement.getDestination());

        this.subscriber.processVerifiedMessage(this.exchange(6, 0, 1, false, List.of(), List.of("a")));
        assertInstanceOf(PolicyExchangeAcknowledgementMessage.class, this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        this.subscriber.processVerifiedMessage(message);

        assertInstanceOf(PolicyExchangeAcknowledgementMessage.class, this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        assertTrue(this.getDecision().isDenying(), "An outdated policy exchange must not revive a removed policy.");
    }

    /**
     * Only the PASP of a PDP determines its policies.
     */
    @Test
    public void testExchangeOfAnotherHostIsDiscarded() throws Exception {
        PolicyExchangeMessage message = new PolicyExchangeMessage(InetAddress.getByName("127.0.0.66"), this.pdp, null,
                new PolicyExchange(1, 0, 1, true, List.of(policy("a", "PT60S")), List.of()));

        this.subscriber.processVerifiedMessage(message);

        assertNull(this.egress.poll(200, TimeUnit.MILLISECONDS));
        assertTrue(this.getDecision().isDenying());
    }

    /**
     * A modified policy takes effect, and a policy that did not change keeps its evaluator, whose access decision would
     * otherwise be replaced and thereby prolonged by a complete policy exchange.
     */
    @Test
    public void testUnchangedPolicyKeepsItsDecision() throws Exception {
        this.subscriber.processVerifiedMessage(this.exchange(1, 0, 1, true, List.of(policy("a", "PT60S")), List.of()));
        AccessDecision decision = this.getDecision();
        Thread.sleep(20);

        this.subscriber.processVerifiedMessage(this.exchange(2, 0, 1, true, List.of(policy("a", "PT60S")), List.of()));
        assertEquals(decision.getValidUntil(), this.getDecision().getValidUntil());

        this.subscriber.processVerifiedMessage(this.exchange(3, 0, 1, false, List.of(policy("a", "PT90S")), List.of()));
        assertTrue(this.getDecision().getValidUntil().isAfter(decision.getValidUntil()));
    }

    /**
     * The attributes of a removed policy are no longer fetched, unless another policy requires them.
     */
    @Test
    public void testAttributeOfARemovedPolicyIsUnsubscribed() throws Exception {
        AttributeIdentifier identifier = new AttributeIdentifier("intruded", InetAddress.getByName("127.0.0.100"));
        this.subscriber.processVerifiedMessage(this.exchange(1, 0, 1, true, List.of(dynamicPolicy("a"), dynamicPolicy("b")),
                List.of()));
        assertInstanceOf(AttributeExchangeRequestMessage.class, this.pollIgnoringAcknowledgements());

        this.subscriber.processVerifiedMessage(this.exchange(2, 0, 1, false, List.of(), List.of("a")));
        assertTrue(this.attributeSubscriber.isSubscribed(identifier), "Another policy still requires the attribute.");

        this.subscriber.processVerifiedMessage(this.exchange(3, 0, 1, false, List.of(), List.of("b")));
        assertEquals(Set.of(), this.attributeSubscriber.getSubscribedAttributes());
    }

    private AccessControlMessage<?> pollIgnoringAcknowledgements() throws InterruptedException {
        AccessControlMessage<?> message = this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        while (message instanceof PolicyExchangeAcknowledgementMessage) {
            message = this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        }
        return message;
    }

    private AccessDecision getDecision() {
        return this.evaluationManager.getDecisions(this.frame).get(0);
    }

    private PolicyExchangeMessage exchange(long exchange, int part, int parts, boolean complete,
                                           List<PolicyDefinition> policies, List<String> removed) {
        return new PolicyExchangeMessage(this.pasp, this.pdp, null,
                new PolicyExchange(exchange, part, parts, complete, policies, removed));
    }

    private static PolicyDefinition policy(String identifier, String validity) throws Exception {
        return read("""
                {"id": "%s", "action": "GRANT", "nexthop": ["192.168.0.61"], "maxValidity": "%s",
                 "flow": {"type": "ethernet", "source": "%s"}}
                """.formatted(identifier, validity, SOURCE_MAC));
    }

    private static PolicyDefinition denyingPolicy(String identifier) throws Exception {
        return read("""
                {"id": "%s", "action": "DENY", "maxValidity": "PT60S", "flow": {"type": "ethernet", "source": "%s"}}
                """.formatted(identifier, SOURCE_MAC));
    }

    private static PolicyDefinition dynamicPolicy(String identifier) throws Exception {
        return read("""
                {"id": "%s", "action": "GRANT", "nexthop": ["192.168.0.61"], "flow": {"type": "ethernet", "source": "%s"},
                 "auxiliary": [{"type": "numeric", "attribute": "intruded", "provider": "127.0.0.100", "operator": "EQUAL", "value": 0}]}
                """.formatted(identifier, SOURCE_MAC));
    }

    private static PolicyDefinition read(String json) throws Exception {
        return new JsonProcessor().convertToObject(json, PolicyDefinition.class);
    }
}
