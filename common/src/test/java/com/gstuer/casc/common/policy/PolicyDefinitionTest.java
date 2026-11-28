package com.gstuer.casc.common.policy;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessPolicy;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.LongAttribute;
import com.gstuer.casc.common.attribute.PolicyAttribute;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.PolicyExchangeMessage;
import com.gstuer.casc.common.serialization.JsonProcessor;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how a policy is read from its JSON representation and how it is transmitted between a PASP and a PDP.
 */
public class PolicyDefinitionTest {
    private static final String FLOW = "\"flow\": {\"type\": \"ethernet\", \"source\": \"2c:cf:67:a8:51:24\"}";

    /**
     * The policy of the running example is granted as long as no intrusion is reported. A value that is not available
     * does not satisfy the negation, which is the auxiliary precondition of this policy.
     */
    @Test
    public void testDynamicPolicyIsEvaluatedAgainstItsAttribute() throws Exception {
        AccessPolicy policy = read("""
                {"id": "mms", "action": "GRANT", "nexthop": ["192.168.0.61"], %s,
                 "auxiliary": [{"type": "not", "operand": {"type": "numeric", "attribute": "intruded",
                   "provider": "192.168.0.100", "operator": "EQUAL", "value": 1}}]}
                """.formatted(FLOW)).constructPolicy();
        AttributeIdentifier intruded = new AttributeIdentifier("intruded", InetAddress.getByName("192.168.0.100"));

        assertEquals(Set.of(intruded), policy.getPredicate().getRequiredAttributeIdentifiers());
        assertTrue(policy.evaluate(Map.of(intruded, attribute(intruded, 0L))).isGranting());
        assertEquals(AccessDecision.Action.NOTAPPLICABLE, policy.evaluate(Map.of(intruded, attribute(intruded, 1L))).getAction());
        assertEquals(AccessDecision.Action.NOTAPPLICABLE, policy.evaluate(Map.of()).getAction());
    }

    /**
     * The list of an auxiliary precondition is a conjunction, as all auxiliary predicates of a policy have to hold, and
     * its predicates are trees of logical connectives.
     */
    @Test
    public void testAuxiliaryPreconditionIsAConjunctionOfPredicateTrees() throws Exception {
        AttributeIdentifier a = new AttributeIdentifier("a", InetAddress.getByName("127.0.0.1"));
        AttributeIdentifier b = new AttributeIdentifier("b", InetAddress.getByName("127.0.0.1"));
        AttributeIdentifier c = new AttributeIdentifier("c", InetAddress.getByName("127.0.0.1"));
        AccessPolicy policy = read("""
                {"id": "tree", "action": "GRANT", "nexthop": ["192.168.0.61"], %s,
                 "auxiliary": [
                   {"type": "numeric", "attribute": "a", "provider": "127.0.0.1", "operator": "GREATER_THAN", "value": 5},
                   {"type": "or", "operands": [
                     {"type": "numeric", "attribute": "b", "provider": "127.0.0.1", "operator": "EQUAL", "value": 1},
                     {"type": "numeric", "attribute": "c", "provider": "127.0.0.1", "operator": "LESS_THAN", "value": 3}
                   ]}
                 ]}
                """.formatted(FLOW)).constructPolicy();

        assertTrue(policy.evaluate(Map.of(a, attribute(a, 6L), b, attribute(b, 1L), c, attribute(c, 9L))).isGranting());
        assertTrue(policy.evaluate(Map.of(a, attribute(a, 6L), b, attribute(b, 0L), c, attribute(c, 2L))).isGranting());
        assertFalse(policy.evaluate(Map.of(a, attribute(a, 5L), b, attribute(b, 1L), c, attribute(c, 2L))).isGranting());
        assertFalse(policy.evaluate(Map.of(a, attribute(a, 6L), b, attribute(b, 0L), c, attribute(c, 9L))).isGranting());
    }

    /**
     * A static policy states a non-attribute-related maximum time of validity, which limits its access decisions.
     */
    @Test
    public void testStaticPolicyIsLimitedByItsMaximumValidity() {
        AccessPolicy policy = read("""
                {"id": "sv", "action": "GRANT", "nexthop": ["192.168.0.61"], "maxValidity": "PT2H", %s}
                """.formatted(FLOW)).constructPolicy();

        AccessDecision decision = policy.evaluate(Map.of());
        assertTrue(decision.isGranting());
        assertTrue(decision.getValidUntil().isAfter(Instant.now().plus(Duration.ofMinutes(119))));
        assertTrue(decision.getValidUntil().isBefore(Instant.now().plus(Duration.ofMinutes(121))));
    }

    /**
     * Several next hops are stated for a flow that several devices receive, and a denying policy states none.
     */
    @Test
    public void testNextHopsFollowTheAction() throws Exception {
        AccessPolicy grant = read("""
                {"id": "g", "action": "GRANT", "nexthop": ["192.168.0.61", "192.168.0.60"], "maxValidity": "PT5S", %s}
                """.formatted(FLOW)).constructPolicy();
        AccessPolicy deny = read("{\"id\": \"d\", \"action\": \"DENY\", \"maxValidity\": \"PT5S\", " + FLOW + "}")
                .constructPolicy();

        assertEquals(Set.of(InetAddress.getByName("192.168.0.61"), InetAddress.getByName("192.168.0.60")), grant.getNextHops());
        assertEquals(AccessDecision.Action.DENY, deny.getAction());
        assertTrue(deny.getNextHops().isEmpty());
    }

    /**
     * A policy that is not valid is rejected with a message that names it, as it must not be enforced in another form
     * than the operator stated.
     */
    @Test
    public void testInvalidPoliciesAreRejected() {
        for (String policy : List.of(
                "{\"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], \"maxValidity\": \"PT5S\", " + FLOW + "}",
                "{\"id\": \"x\", \"action\": \"NOTAPPLICABLE\", \"maxValidity\": \"PT5S\", " + FLOW + "}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"maxValidity\": \"PT5S\", " + FLOW + "}",
                "{\"id\": \"x\", \"action\": \"DENY\", \"nexthop\": [\"10.0.0.1\"], \"maxValidity\": \"PT5S\", " + FLOW + "}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], \"maxValidity\": \"PT5S\"}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], " + FLOW + "}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], \"maxValidity\": \"PT0.5S\", " + FLOW + "}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], \"maxValidity\": \"PT5S\", " + FLOW
                        + ", \"auxiliary\": [{\"type\": \"not\", \"operand\": {\"type\": \"numeric\", \"attribute\": \"a\","
                        + " \"provider\": \"10.0.0.1\", \"operator\": \"EQUAL\", \"value\": 1}}]}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], " + FLOW
                        + ", \"auxiliary\": [{\"type\": \"numeric\", \"attribute\": \"a\"}]}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], " + FLOW
                        + ", \"auxiliary\": [{\"type\": \"and\", \"operands\": []}]}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], " + FLOW
                        + ", \"auxiliary\": [{\"type\": \"numeric\", \"attribute\": \"a\", \"provider\": \"10.0.0.1\","
                        + " \"operator\": \"EQUALS\", \"value\": 1}]}",
                "{\"id\": \"x\", \"action\": \"GRANT\", \"nexthop\": [\"10.0.0.1\"], \"flow\": {\"type\": 5}, \"maxValidity\": \"PT5S\"}")) {
            assertThrows(IllegalArgumentException.class, () -> read(policy).constructPolicy(), policy);
        }
    }

    /**
     * A policy exchange survives the wire format, and its signing data is reproducible from the received message, as a
     * PDP could not verify it otherwise. The exchanged form of a policy does not disclose the other PDPs of a PASP.
     */
    @Test
    public void testPolicyExchangeSurvivesTheWireFormat() throws Exception {
        PolicyDefinition policy = read("""
                {"id": "mms", "action": "GRANT", "nexthop": ["192.168.0.61"], %s, "pdps": ["192.168.0.64"],
                 "auxiliary": [{"type": "numeric", "attribute": "a", "provider": "127.0.0.1", "operator": "EQUAL", "value": 1}]}
                """.formatted(FLOW));
        PolicyDefinition exchangedPolicy = policy.constructExchangedDefinition();
        assertNull(exchangedPolicy.pdps());
        PolicyExchangeMessage message = new PolicyExchangeMessage(InetAddress.getByName("192.168.0.64"), null,
                new PolicyExchange(7, 0, 1, false, List.of(exchangedPolicy), List.of("old")));

        JsonProcessor jsonProcessor = new JsonProcessor();
        PolicyExchangeMessage received = (PolicyExchangeMessage) jsonProcessor
                .deserialize(jsonProcessor.serialize(message), AccessControlMessage.class);

        assertEquals(message.getPayload(), received.getPayload());
        assertEquals("old", received.getPayload().removedPolicies().get(0));
        assertArrayEquals(message.getSigningData(), received.getSigningData());
        received.getPayload().policies().get(0).constructPolicy();
    }

    /**
     * The signature of a policy exchange covers its policies and the removed policies, as a host without the key of the
     * PASP must not be able to change what a PDP enforces.
     */
    @Test
    public void testSigningDataCoversThePoliciesOfAnExchange() {
        PolicyDefinition policy = read("{\"id\": \"a\", \"action\": \"DENY\", \"maxValidity\": \"PT5S\", " + FLOW + "}");
        PolicyDefinition otherPolicy = read("{\"id\": \"a\", \"action\": \"DENY\", \"maxValidity\": \"PT6S\", " + FLOW + "}");
        byte[] signingData = new PolicyExchange(1, 0, 1, false, List.of(policy), List.of()).getSigningData();

        assertFalse(Arrays.equals(signingData, new PolicyExchange(1, 0, 1, false, List.of(otherPolicy), List.of()).getSigningData()));
        assertFalse(Arrays.equals(signingData, new PolicyExchange(1, 0, 1, false, List.of(policy), List.of("b")).getSigningData()));
        assertFalse(Arrays.equals(signingData, new PolicyExchange(1, 0, 1, true, List.of(policy), List.of()).getSigningData()));
        assertFalse(Arrays.equals(signingData, new PolicyExchange(2, 0, 1, false, List.of(policy), List.of()).getSigningData()));
    }

    private static PolicyDefinition read(String json) {
        try {
            return new JsonProcessor().convertToObject(json, PolicyDefinition.class);
        } catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
    }

    private static PolicyAttribute<?> attribute(AttributeIdentifier identifier, long value) {
        return new LongAttribute(identifier, Instant.now(), Duration.ofSeconds(5), value);
    }
}
