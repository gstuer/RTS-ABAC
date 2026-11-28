package com.gstuer.casc.pasp;

import com.gstuer.casc.common.cryptography.EncodedKey;
import com.gstuer.casc.common.cryptography.NoOperationAuthenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.KeyExchangeMessage;
import com.gstuer.casc.common.message.PolicyExchangeAcknowledgementMessage;
import com.gstuer.casc.common.message.PolicyExchangeMessage;
import com.gstuer.casc.common.message.PolicyExchangeRequestMessage;
import com.gstuer.casc.common.policy.PolicyDefinition;
import com.gstuer.casc.common.policy.PolicyExchange;
import com.gstuer.casc.common.policy.PolicyExchangeAcknowledgement;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static com.gstuer.casc.pasp.PolicyConfigurationTest.document;
import static com.gstuer.casc.pasp.PolicyConfigurationTest.policy;
import static com.gstuer.casc.pasp.PolicyConfigurationTest.read;
import static com.gstuer.casc.pasp.PolicyConfigurationTest.restrictedPolicy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the policy exchange of a PASP with its PDPs.
 */
// A distributor repeats unacknowledged parts, so a test waiting for another part would otherwise never end.
@Timeout(60)
public class PolicyControllerTest {
    private static final long TIMEOUT_SECONDS = 5;
    private static final String FIRST_PDP = "127.0.0.64";
    private static final String SECOND_PDP = "127.0.0.65";

    private BlockingQueue<AccessControlMessage<?>> egress;
    private InetAddress pasp;
    private InetAddress firstPdp;
    private InetAddress secondPdp;
    private NoOperationAuthenticator remote;

    @BeforeEach
    public void setUp() throws Exception {
        this.egress = new LinkedBlockingQueue<>();
        this.pasp = InetAddress.getByName("127.0.0.100");
        this.firstPdp = InetAddress.getByName(FIRST_PDP);
        this.secondPdp = InetAddress.getByName(SECOND_PDP);
        this.remote = new NoOperationAuthenticator();
        this.remote.initializeKeyPair();
    }

    /**
     * A PDP that requests a complete policy exchange receives all policies that apply to it.
     */
    @Test
    public void testCompleteExchangeStatesThePoliciesOfThePdp() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP, SECOND_PDP), policy("all", "PT5S"),
                restrictedPolicy("restricted", "PT5S", SECOND_PDP)));

        this.requestExchange(controller, this.firstPdp);
        PolicyExchange exchange = this.pollExchange(this.firstPdp);

        assertTrue(exchange.complete());
        assertEquals(Set.of("all"), getIdentifiers(exchange));
    }

    /**
     * A PDP that the configuration does not name receives no policies.
     */
    @Test
    public void testUnknownPdpReceivesNoPolicies() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP), policy("all", "PT5S")));

        this.requestExchange(controller, this.secondPdp);

        assertNull(this.egress.poll(300, TimeUnit.MILLISECONDS));
    }

    /**
     * A modified configuration is distributed as an incremental policy exchange that states the created and modified
     * policies and the identifiers of the removed ones, but no policy that did not change.
     */
    @Test
    public void testChangesAreDistributedIncrementally() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP), policy("kept", "PT5S"),
                policy("modified", "PT5S"), policy("removed", "PT5S")));

        controller.updateConfiguration(read(document(List.of(FIRST_PDP), policy("kept", "PT5S"), policy("modified", "PT6S"),
                policy("created", "PT5S"))));
        PolicyExchange exchange = this.pollExchange(this.firstPdp);

        assertFalse(exchange.complete());
        assertEquals(Set.of("modified", "created"), getIdentifiers(exchange));
        assertEquals(List.of("removed"), exchange.removedPolicies());
    }

    /**
     * An unchanged configuration causes no policy exchange, e.g. if only the formatting of the document was changed.
     */
    @Test
    public void testUnchangedConfigurationCausesNoExchange() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP), policy("kept", "PT5S")));

        controller.updateConfiguration(read(document(List.of(FIRST_PDP), policy("kept", "PT5S"))));

        assertNull(this.egress.poll(300, TimeUnit.MILLISECONDS));
    }

    /**
     * A change of the PDPs a policy is restricted to creates the policy at one PDP and removes it at the other one.
     */
    @Test
    public void testRestrictionChangeMovesThePolicy() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP, SECOND_PDP),
                restrictedPolicy("moved", "PT5S", FIRST_PDP)));

        controller.updateConfiguration(read(document(List.of(FIRST_PDP, SECOND_PDP),
                restrictedPolicy("moved", "PT5S", SECOND_PDP))));

        List<PolicyExchange> exchanges = List.of(this.pollExchange(null), this.pollExchange(null));
        assertEquals(1, exchanges.stream().filter(exchange -> exchange.removedPolicies().equals(List.of("moved"))).count());
        assertEquals(1, exchanges.stream().filter(exchange -> getIdentifiers(exchange).equals(Set.of("moved"))).count());
    }

    /**
     * A part is repeated until the PDP acknowledges it, as a PDP must not miss a change of a policy, and the changes
     * reach a PDP in the order in which they were made.
     */
    @Test
    public void testPartIsRepeatedUntilItIsAcknowledged() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP), policy("first", "PT5S")));
        controller.updateConfiguration(read(document(List.of(FIRST_PDP), policy("first", "PT6S"))));
        controller.updateConfiguration(read(document(List.of(FIRST_PDP), policy("first", "PT7S"))));

        PolicyExchange exchange = this.pollExchange(this.firstPdp);
        assertEquals(exchange, this.pollExchange(this.firstPdp), "An unacknowledged part has to be repeated.");

        this.acknowledge(controller, exchange);
        PolicyExchange nextExchange;
        do {
            nextExchange = this.pollExchange(this.firstPdp);
        } while (nextExchange.equals(exchange));
        assertNotEquals(exchange.exchange(), nextExchange.exchange());
        assertTrue(nextExchange.exchange() > exchange.exchange());
    }

    /**
     * The acknowledgement of another part does not end the repetition, e.g. a delayed acknowledgement of a former one.
     */
    @Test
    public void testAcknowledgementOfAnotherPartIsIgnored() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP), policy("first", "PT5S")));
        controller.updateConfiguration(read(document(List.of(FIRST_PDP), policy("first", "PT6S"))));
        controller.updateConfiguration(read(document(List.of(FIRST_PDP), policy("first", "PT7S"))));
        PolicyExchange exchange = this.pollExchange(this.firstPdp);

        controller.handleRequest(new PolicyExchangeAcknowledgementMessage(this.firstPdp, this.pasp, null,
                new PolicyExchangeAcknowledgement(exchange.exchange() - 1, 0)).sign(this.remote));

        assertEquals(exchange, this.pollExchange(this.firstPdp), "The part has to be repeated until it is acknowledged.");
    }

    /**
     * A policy exchange is split into several parts, as a message is transmitted in one datagram, and the parts of a
     * large policy set are transmitted in order, each after the previous one was acknowledged.
     */
    @Test
    public void testLargeExchangeIsSplitIntoParts() throws Exception {
        List<String> policies = new ArrayList<>();
        for (int index = 0; index < 100; index++) {
            policies.add(policy("policy-" + index, "PT5S"));
        }
        PolicyController controller = this.createController(document(List.of(FIRST_PDP), policies.toArray(String[]::new)));

        this.requestExchange(controller, this.firstPdp);
        Set<String> received = new HashSet<>();
        PolicyExchange part = this.pollExchange(this.firstPdp);
        assertTrue(part.parts() > 1, "A large policy set has to be split.");
        for (int index = 0; index < part.parts(); index++) {
            while (part.part() != index) {
                part = this.pollExchange(this.firstPdp);
            }
            assertTrue(new PolicyExchangeMessageSize(part).isBelowDatagramSize());
            received.addAll(getIdentifiers(part));
            this.acknowledge(controller, part);
            if (index < part.parts() - 1) {
                part = this.pollExchange(this.firstPdp);
            }
        }
        assertEquals(100, received.size());
    }

    /**
     * A complete policy exchange supersedes a change that was not acknowledged yet, as it states all policies. This
     * occurs if a PDP restarts while a PASP repeats a change, which the PDP would otherwise apply to no policy set at all.
     */
    @Test
    public void testCompleteExchangeSupersedesAPendingChange() throws Exception {
        PolicyController controller = this.createController(document(List.of(FIRST_PDP), policy("first", "PT5S")));
        controller.updateConfiguration(read(document(List.of(FIRST_PDP), policy("first", "PT6S"))));
        assertFalse(this.pollExchange(this.firstPdp).complete());

        this.requestExchange(controller, this.firstPdp);

        PolicyExchange exchange;
        do {
            exchange = this.pollExchange(this.firstPdp);
        } while (!exchange.complete());
        assertEquals(Set.of("first"), getIdentifiers(exchange));
    }

    private PolicyController createController(String document) throws Exception {
        PolicyController controller = new PolicyController(this.egress, this.pasp, new NoOperationAuthenticator(),
                read(document));
        // Seed the keys of the PDPs through the key exchange the controller handles itself
        for (InetAddress pdp : List.of(this.firstPdp, this.secondPdp)) {
            controller.handleRequest(new KeyExchangeMessage(pdp, this.pasp, null,
                    new EncodedKey(NoOperationAuthenticator.ALGORITHM_IDENTIFIER,
                            this.remote.getVerificationKey().getEncoded())).sign(this.remote));
        }
        return controller;
    }

    private void requestExchange(PolicyController controller, InetAddress pdp) throws Exception {
        controller.handleRequest(new PolicyExchangeRequestMessage(pdp, this.pasp, null, 1L).sign(this.remote));
    }

    private void acknowledge(PolicyController controller, PolicyExchange part) throws Exception {
        controller.handleRequest(new PolicyExchangeAcknowledgementMessage(this.firstPdp, this.pasp, null,
                new PolicyExchangeAcknowledgement(part.exchange(), part.part())).sign(this.remote));
    }

    private PolicyExchange pollExchange(InetAddress destination) throws InterruptedException {
        AccessControlMessage<?> message = this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        PolicyExchangeMessage exchangeMessage = assertInstanceOf(PolicyExchangeMessage.class, message);
        if (destination != null) {
            assertEquals(destination, exchangeMessage.getDestination());
        }
        return exchangeMessage.getPayload();
    }

    private static Set<String> getIdentifiers(PolicyExchange exchange) {
        return exchange.policies().stream().map(PolicyDefinition::id).collect(Collectors.toSet());
    }

    /**
     * The size of a part is bounded well below the size of a datagram.
     */
    private record PolicyExchangeMessageSize(PolicyExchange part) {
        private boolean isBelowDatagramSize() {
            return this.part.getSigningData().length < 16 * 1024;
        }
    }
}
