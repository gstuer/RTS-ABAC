package com.gstuer.casc.pep.access;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessDecisionVerdict;
import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.cryptography.EncodedKey;
import com.gstuer.casc.common.cryptography.NoOperationAuthenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AccessDecisionMessage;
import com.gstuer.casc.common.message.AccessRequestMessage;
import com.gstuer.casc.common.message.AccessVerificationMessage;
import com.gstuer.casc.common.message.AccessVerificationRequestMessage;
import com.gstuer.casc.common.message.KeyExchangeMessage;
import com.gstuer.casc.common.message.PayloadExchangeMessage;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.pattern.EthernetPattern;
import com.gstuer.casc.common.pattern.PatternFactory;
import org.junit.jupiter.api.BeforeEach;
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
import java.security.InvalidKeyException;
import java.security.SignatureException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class AuthorizationManagerTest {
    private static final MacAddress SOURCE_MAC = MacAddress.getByName("00:00:00:00:00:00");
    private static final MacAddress DESTINATION_MAC = MacAddress.getByName("ff:ff:ff:ff:ff:ff");
    private static final long TIMEOUT_SECONDS = 5;

    private BlockingQueue<AccessControlMessage<?>> egress;
    private AuthenticationClient authenticationClient;
    private InetAddress scope;
    private InetAddress authorizationAuthority;
    private InetAddress verificationAuthority;
    private InetAddress secondVerificationAuthority;
    private InetAddress nextHop;
    private InetAddress secondNextHop;

    @BeforeEach
    public void setUp() throws Exception {
        this.egress = new LinkedBlockingQueue<>();
        this.scope = InetAddress.getByName("127.0.0.1");
        this.authorizationAuthority = InetAddress.getByName("127.0.0.2");
        this.verificationAuthority = InetAddress.getByName("127.0.0.3");
        this.secondVerificationAuthority = InetAddress.getByName("127.0.0.5");
        this.nextHop = InetAddress.getByName("127.0.0.4");
        this.secondNextHop = InetAddress.getByName("127.0.0.6");

        // The no-operation authenticator accepts every signature, so no key exchange over the network is required.
        this.authenticationClient = new AuthenticationClient(this.authorizationAuthority,
                new NoOperationAuthenticator(), this.egress);
        this.seedVerifier(this.authorizationAuthority);
        this.seedVerifier(this.verificationAuthority);
        this.seedVerifier(this.secondVerificationAuthority);
        this.egress.clear();
    }

    //
    // Server-aided verification of the access decisions of a session initialization
    //

    @Test
    public void testIncomingSessionInitializationIsInstalledWithoutVerification() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);

        manager.processMessage(this.sessionInitialization(decision));

        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
        assertTrue(this.egress.isEmpty(), "No verification request must be sent if verification is disabled.");
    }

    /**
     * A PEP submits the access decisions of a session initialization to the PDP that verifies the direction they
     * govern, and enforces them once that PDP confirms them. The decisions themselves are submitted rather than
     * their flow pattern, so that the response states a verdict per decision.
     */
    @Test
    public void testIncomingDecisionIsInstalledAfterItIsConfirmed() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        Thread worker = startThread(() -> manager.processMessage(message));
        AccessControlMessage<?> request = this.pollEgress();
        assertInstanceOf(AccessVerificationRequestMessage.class, request);
        assertEquals(this.verificationAuthority, request.getDestination());
        assertEquals(List.of(decision), request.getPayload(), "The decisions to be verified are submitted.");
        assertFalse(manager.authorizeIncoming(this.payloadExchange()).isPresent(),
                "An unverified access decision must not be effective.");

        manager.processMessage(this.verification(decision));
        join(worker);

        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * An access decision that the verifying PDP does not confirm is discarded, i.e. it is not written into the
     * decision cache of the direction that PDP verifies.
     */
    @Test
    public void testIncomingDecisionIsDiscardedAfterItIsRejected() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());

        manager.processMessage(this.verification(this.verificationAuthority, reject(decision)));
        join(worker);

        assertFalse(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * The verdicts of a PDP that verifies no direction of this PEP are ignored, so that a response of the issuing
     * PDP cannot satisfy the verification of its own session initialization.
     */
    @Test
    public void testVerificationFromUnknownAuthorityIsIgnored() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());

        manager.processMessage(this.verification(this.authorizationAuthority, confirm(decision)));
        assertFalse(manager.authorizeIncoming(this.payloadExchange()).isPresent());

        manager.processMessage(this.verification(decision));
        join(worker);
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * A session initialization is verified in one request per verifying PDP rather than one per access decision, so
     * that its verification costs one round trip per PDP. Each PDP receives exactly the decisions written into the
     * cache of the direction it verifies.
     */
    @Test
    public void testDecisionsOfOneDirectionAreVerifiedInOneRequest() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision firstDecision = grant(pattern(), this.scope, 60);
        AccessDecision secondDecision = grant(specificPattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(firstDecision, secondDecision);

        Thread worker = startThread(() -> manager.processMessage(message));
        AccessControlMessage<?> request = this.pollEgress();
        assertInstanceOf(AccessVerificationRequestMessage.class, request);
        assertEquals(List.of(firstDecision, secondDecision), request.getPayload(),
                "Both decisions of the session initialization are verified in one request.");

        manager.processMessage(this.verification(firstDecision, secondDecision));
        join(worker);
        assertTrue(this.egress.isEmpty(), "One round trip per verifying PDP has to suffice.");
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * Each verifying PDP receives all decisions of a session initialization together with its flow, as it confirms
     * them only if they include each of its own decisions for that flow. Each PDP still vouches for the cache of its
     * own direction only.
     */
    @Test
    public void testDecisionsOfBothDirectionsAreVerifiedByTheirOwnAuthority() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority,
                this.secondVerificationAuthority);
        AccessDecision incomingDecision = grant(pattern(), this.scope, 60);
        AccessDecision outgoingDecision = grant(pattern(), this.nextHop, 60);
        AccessDecisionMessage message = this.sessionInitialization(incomingDecision, outgoingDecision);

        // A data frame of the flow awaits the session initialization, so that the outgoing decision is enforced
        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, packet())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        // The two verifying PDPs are requested one after another, in no particular order
        Thread worker = startThread(() -> manager.processMessage(message));
        Map<InetAddress, List<AccessDecision>> requests = new HashMap<>();
        for (int request = 0; request < 2; request++) {
            AccessControlMessage<?> verificationRequest = this.pollEgress();
            assertInstanceOf(AccessVerificationRequestMessage.class, verificationRequest);
            List<AccessDecision> decisions = ((AccessVerificationRequestMessage) verificationRequest).getPayload();
            assertEquals(pattern(), ((AccessVerificationRequestMessage) verificationRequest).getRequestPattern());
            requests.put(verificationRequest.getDestination(), decisions);
            manager.processMessage(this.verification(verificationRequest.getDestination(),
                    decisions.stream().map(this::confirm).toArray(AccessDecisionVerdict[]::new)));
        }
        join(worker);
        join(frame);

        // Each PDP verifies all decisions of the session initialization
        assertEquals(List.of(incomingDecision, outgoingDecision), requests.get(this.verificationAuthority));
        assertEquals(List.of(incomingDecision, outgoingDecision), requests.get(this.secondVerificationAuthority));
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
        assertEquals(1, result.get().size());
    }

    /**
     * A denying or non-applicable access decision has an empty next hop set and is written into the cache of both
     * directions, so that it requires the green light of both verifying PDPs. If only one of them confirms it, the
     * decision constrains only the direction of the confirming PDP: here the outgoing PDP rejects the denial, so
     * that the granting decision of the same session initialization remains in force for the outgoing data frames.
     */
    @Test
    public void testDecisionOfBothDirectionsRequiresBothAuthorities() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority,
                this.secondVerificationAuthority);
        AccessDecision grant = grant(pattern(), this.nextHop, 60);
        AccessDecision denial = deny(pattern(), 60);
        AccessDecisionMessage message = this.sessionInitialization(grant, denial);

        // A data frame of the flow awaits the session initialization, so that the outgoing decisions are enforced
        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, packet())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        // The PDP of the incoming direction confirms the denial, the one of the outgoing direction rejects it
        Thread worker = startThread(() -> manager.processMessage(message));
        for (int request = 0; request < 2; request++) {
            AccessControlMessage<?> verificationRequest = this.pollEgress();
            InetAddress authority = verificationRequest.getDestination();
            List<AccessDecision> decisions = ((AccessVerificationRequestMessage) verificationRequest).getPayload();
            assertTrue(decisions.contains(denial), "The denial is verified by both PDPs.");
            AccessDecisionVerdict[] verdicts = decisions.stream()
                    .map(decision -> authority.equals(this.secondVerificationAuthority) && decision.isDenying()
                            ? this.reject(decision) : this.confirm(decision))
                    .toArray(AccessDecisionVerdict[]::new);
            manager.processMessage(this.verification(authority, verdicts));
        }
        join(worker);
        join(frame);

        // The outgoing cache holds the grant alone, as its PDP did not confirm the denial
        assertEquals(1, result.get().size(),
                "A denial that the outgoing PDP rejects must not constrain the outgoing data frames.");
    }

    /**
     * The decision cache of a direction follows the verdict of the PDP that verifies that direction. A denial that
     * governs both directions therefore constrains the incoming data frames if and only if the PDP verifying the
     * incoming direction confirms it, independently of the verdict of the other PDP.
     */
    @Test
    public void testIncomingCacheFollowsTheVerdictOfTheIncomingAuthority() throws Exception {
        assertFalse(this.isIncomingFrameAccepted(true),
                "A denial confirmed for the incoming direction overrides the grant of the same flow.");
        assertTrue(this.isIncomingFrameAccepted(false),
                "A denial rejected for the incoming direction leaves the grant of the same flow in force.");
    }

    /**
     * A retained verdict avoids a further verification of a renewed access decision only if it covers the period of
     * validity of the renewal, as a PEP enforces a decision no longer than its verdict is valid.
     */
    @Test
    public void testRenewedDecisionWithinItsVerdictReusesTheVerdict() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 30);
        AccessDecisionMessage message = this.sessionInitialization(decision);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, new AccessDecisionVerdict(decision, true,
                Instant.now().plusSeconds(60))));
        join(worker);
        this.egress.clear();

        // The renewal states the same authorization for a longer period of validity that the verdict still covers
        AccessDecision renewedDecision = grant(pattern(), this.scope, 45);
        assertEquals(decision.getAuthorization(), renewedDecision.getAuthorization());
        manager.processMessage(this.sessionInitialization(renewedDecision));

        assertTrue(this.egress.isEmpty(), "A renewed decision within its verdict must not be verified again.");
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * A renewed access decision that outlives the retained verdict is verified anew rather than limited to the verdict.
     * A next hop would otherwise lose the decision with the verdict and receive the next one only with the next renewal
     * of the requesting PEP, which interrupts a flow although both PDPs agree on it.
     */
    @Test
    public void testRenewedDecisionBeyondItsVerdictIsVerifiedAnew() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, new AccessDecisionVerdict(decision, true,
                decision.getValidUntil())));
        join(worker);
        this.egress.clear();

        AccessDecision renewedDecision = grant(pattern(), this.scope, 120);
        AccessDecisionMessage renewal = this.sessionInitialization(renewedDecision);
        Thread renewalWorker = startThread(() -> manager.processMessage(renewal));

        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress(),
                "A renewal outliving the verdict has to be verified anew.");
        manager.processMessage(this.verification(renewedDecision));
        join(renewalWorker);
    }

    /**
     * A verifying PDP vouches for an access decision for the period of validity of its verdict only. A decision is
     * therefore enforced until then at the latest, whatever validity the issuing PDP states, as a compromised PDP
     * could otherwise have a decision confirmed once and state a validity of its choice.
     */
    @Test
    public void testConfirmedDecisionIsEnforcedUntilItsVerdictExpires() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 3600);
        Instant verdictExpiry = Instant.now().plusMillis(300);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority,
                new AccessDecisionVerdict(decision, true, verdictExpiry)));
        join(worker);
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());

        Thread.sleep(400);
        assertFalse(manager.authorizeIncoming(this.payloadExchange()).isPresent(),
                "A decision must not outlive the verdict of the verifying PDP.");
    }

    /**
     * An access decision received repeatedly, e.g. for several flows that a policy governs, is verified once, also if
     * the verdict expires before the decision, so that a renewal costs one verification per decision rather than one
     * per flow.
     */
    @Test
    public void testIdenticalDecisionIsVerifiedOnce() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 120);
        AccessDecisionMessage message = this.sessionInitialization(decision);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, new AccessDecisionVerdict(decision, true,
                Instant.now().plusSeconds(60))));
        join(worker);
        this.egress.clear();

        manager.processMessage(message);

        assertTrue(this.egress.isEmpty(), "A decision that was just verified must not be verified again.");
    }

    /**
     * A verdict that limits an access decision is renewed ahead of its expiry without a further session initialization.
     * A next hop receives session initializations only when the requesting PEP renews a decision, so that it would
     * otherwise lose the decision with the verdict although both PDPs agree on it.
     */
    @Test
    public void testLimitingVerdictIsRenewedWithoutASessionInitialization() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        Instant verdictExpiry = Instant.now().plusMillis(600);
        manager.processMessage(this.verification(this.verificationAuthority, new AccessDecisionVerdict(decision, true,
                verdictExpiry)));
        join(worker);

        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress(),
                "The limiting verdict has to be requested anew.");
        assertTrue(Instant.now().isBefore(verdictExpiry), "The verdict has to be renewed before it expires.");
        manager.processMessage(this.verification(this.verificationAuthority, new AccessDecisionVerdict(decision, true,
                Instant.now().plusSeconds(30))));

        Thread.sleep(Math.max(0, Instant.now().until(verdictExpiry, java.time.temporal.ChronoUnit.MILLIS)) + 100);
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent(),
                "The decision has to outlive the previous verdict.");
    }

    /**
     * A positive verdict that is about to expire is requested again for an access decision that outlives it, as the
     * decision would otherwise be limited to the expiring verdict and the flow would lose its decision.
     */
    @Test
    public void testExpiringVerdictIsRequestedAgain() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, new AccessDecisionVerdict(decision, true,
                Instant.now().plusMillis(100))));
        join(worker);
        this.egress.clear();

        Thread renewalWorker = startThread(() -> manager.processMessage(message));

        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress(),
                "An expiring verdict has to be requested again.");
        manager.processMessage(this.verification(decision));
        join(renewalWorker);
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * A negative verdict is retained until it expires, also shortly before, so that the outcome of the verification is
     * not disclosed by a repeated verification request.
     */
    @Test
    public void testExpiringNegativeVerdictIsNotRequestedAgain() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, new AccessDecisionVerdict(decision, false,
                Instant.now().plusMillis(150))));
        join(worker);
        this.egress.clear();

        manager.processMessage(message);

        assertTrue(this.egress.isEmpty(), "A negative verdict must not be requested again before it expires.");
    }

    /**
     * The verdicts of one verifying PDP must not satisfy a verification requested from another one, e.g. if the
     * verification of the incoming and of the outgoing direction is delegated to two different PDPs. The PEP signals
     * the unsatisfied verification by repeating its request to the PDP it is waiting for.
     */
    @Test
    public void testVerdictsDoNotSatisfyAVerificationRequestedFromAnotherAuthority() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority,
                this.secondVerificationAuthority);
        AccessDecision denial = deny(pattern(), 60);
        AccessDecisionMessage message = this.sessionInitialization(denial);

        // A denial governs both directions, so that both PDPs are asked one after another
        Thread worker = startThread(() -> manager.processMessage(message));
        InetAddress awaitedAuthority = this.pollEgress().getDestination();
        InetAddress otherAuthority = awaitedAuthority.equals(this.verificationAuthority)
                ? this.secondVerificationAuthority : this.verificationAuthority;

        // The verdict of the PDP that was not asked yet must leave the pending verification unsatisfied, which the
        // PEP signals by repeating its request to the awaited PDP.
        manager.processMessage(this.verification(otherAuthority, confirm(denial)));
        assertEquals(awaitedAuthority, this.pollVerificationRequest(awaitedAuthority).getDestination());

        manager.processMessage(this.verification(awaitedAuthority, confirm(denial)));
        this.pollVerificationRequest(otherAuthority);
        manager.processMessage(this.verification(otherAuthority, confirm(denial)));
        join(worker);
    }

    /**
     * A verdict is retained for its period of validity, so that a session initialization whose decisions were
     * verified before is enforced without a further round trip. Without it, every renewal of an access decision
     * would cost a verification round trip in addition to the access request.
     */
    @Test
    public void testRetainedVerdictAvoidsAFurtherVerification() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(decision));
        join(worker);
        this.egress.clear();

        // The same session initialization is processed again, which must not block on a verification
        manager.processMessage(message);

        assertTrue(this.egress.isEmpty(), "A retained verdict must not be requested again.");
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * A PEP enforces the decisions of a session initialization only for the flow it answers, also for incoming data
     * frames. A compromised PDP could otherwise deliver a general grant for a flow that no more specific policy
     * matches, have it confirmed there, and have it enforced for a flow that a more specific policy denies.
     */
    @Test
    public void testIncomingDecisionsAreEnforcedForTheirFlowOnly() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);

        manager.processMessage(this.sessionInitialization(specificPattern(), grant(pattern(), this.scope, 60)));

        assertTrue(manager.authorizeIncoming(this.payloadExchange(specificPacket())).isPresent(),
                "The decision is enforced for the flow it was delivered for.");
        assertFalse(manager.authorizeIncoming(this.payloadExchange()).isPresent(),
                "A decision delivered for another flow must not authorize this one, although its pattern matches.");
    }

    /**
     * The verdicts for one flow must not satisfy the verification of another flow, as a set of decisions may be
     * complete for one flow only. The PEP repeats its request until the verdicts for the awaited flow arrive.
     */
    @Test
    public void testVerdictsForAnotherFlowDoNotSatisfyAVerification() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, specificPattern(), confirm(decision)));
        this.pollVerificationRequest(this.verificationAuthority);

        manager.processMessage(this.verification(decision));
        join(worker);
        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * Retained verdicts are not reused for another flow, as the verifying PDP judged the completeness of the set for
     * the flow it was asked for.
     */
    @Test
    public void testRetainedVerdictsAreNotReusedForAnotherFlow() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessRequestPattern otherFlow = PatternFactory.derivePatternFrom(specificPacket(10002));
        AccessDecision generalGrant = grant(pattern(), this.scope, 60);
        this.verifySessionInitialization(manager, specificPattern(), generalGrant);

        Thread worker = startThread(() -> {
            try {
                manager.processMessage(this.sessionInitialization(otherFlow, generalGrant));
            } catch (Exception exception) {
                throw new IllegalStateException(exception);
            }
        });
        AccessVerificationRequestMessage request = assertInstanceOf(AccessVerificationRequestMessage.class,
                this.pollEgress(), "The other flow has to be verified anew.");
        assertEquals(otherFlow, request.getRequestPattern());
        manager.processMessage(this.verification(this.verificationAuthority, otherFlow, reject(generalGrant)));
        join(worker);

        assertTrue(manager.authorizeIncoming(this.payloadExchange(specificPacket())).isPresent());
        assertFalse(manager.authorizeIncoming(this.payloadExchange(specificPacket(10002))).isPresent());
    }

    /**
     * Retained verdicts are not reused for a session initialization of the same flow that states other decisions, as a
     * compromised PDP could otherwise omit a decision from a renewal after the complete set was confirmed once.
     */
    @Test
    public void testRetainedVerdictsAreNotReusedForAnotherSetOfDecisions() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision generalGrant = grant(pattern(), this.scope, 60);
        AccessDecision specificDenial = deny(specificPattern(), 60);
        this.verifySessionInitialization(manager, specificPattern(), generalGrant, specificDenial);

        Thread worker = startThread(() -> {
            try {
                manager.processMessage(this.sessionInitialization(specificPattern(), generalGrant));
            } catch (Exception exception) {
                throw new IllegalStateException(exception);
            }
        });
        AccessVerificationRequestMessage request = assertInstanceOf(AccessVerificationRequestMessage.class,
                this.pollEgress(), "A set without the denial has to be verified anew.");
        assertEquals(List.of(generalGrant), request.getPayload());
        manager.processMessage(this.verification(this.verificationAuthority, specificPattern(), reject(generalGrant)));
        join(worker);
    }

    /**
     * A limiting verdict is renewed by verifying the whole session initialization again, as the verifying PDP judges
     * the completeness of the set rather than a single decision.
     */
    @Test
    public void testLimitingVerdictIsRenewedForTheWholeSessionInitialization() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision limited = grant(pattern(), this.scope, 60);
        AccessDecision other = grant(specificPattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(limited, other);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority,
                new AccessDecisionVerdict(limited, true, Instant.now().plusMillis(600)), this.confirm(other)));
        join(worker);

        AccessControlMessage<?> renewal = this.pollEgress();
        assertInstanceOf(AccessVerificationRequestMessage.class, renewal, "The limiting verdict has to be renewed.");
        assertEquals(List.of(limited, other), renewal.getPayload());
    }

    //
    // Incoming data frames that arrive before the session initialization of their flow
    //

    /**
     * The PDP sends the session initialization to the requesting PEP and to the next hops at the same time, so that
     * the first data frame of a flow may arrive at a next hop before its session initialization. The next hop holds the
     * data frame and delivers it once the session initialization is processed.
     */
    @Test
    public void testIncomingFrameIsHeldUntilItsSessionInitialization() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        BlockingQueue<Optional<Packet>> delivered = new LinkedBlockingQueue<>();

        manager.authorizeIncoming(this.payloadExchange(), delivered::add);
        assertTrue(delivered.isEmpty(), "The data frame of a flow without decisions is held, not dropped.");

        manager.processMessage(this.sessionInitialization(grant(pattern(), this.scope, 60)));
        Optional<Packet> packet = delivered.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        assertTrue(Objects.nonNull(packet) && packet.isPresent(), "The held data frame is delivered.");
        manager.close();
    }

    /**
     * A next hop that verifies the session initialization installs the decisions only after the verifying PDP
     * confirmed them, i.e. one round trip after the requesting PEP forwarded the first data frame. The data frame is
     * held during the verification rather than dropped.
     */
    @Test
    public void testIncomingFrameIsHeldWhileTheNextHopVerifies() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        BlockingQueue<Optional<Packet>> delivered = new LinkedBlockingQueue<>();
        AccessDecision decision = grant(pattern(), this.scope, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.authorizeIncoming(this.payloadExchange(), delivered::add);
        assertTrue(delivered.isEmpty(), "The data frame awaits the verification of its session initialization.");

        manager.processMessage(this.verification(decision));
        join(worker);
        Optional<Packet> packet = delivered.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        assertTrue(Objects.nonNull(packet) && packet.isPresent(), "The held data frame is delivered after the verification.");
        manager.close();
    }

    /**
     * A held data frame is dropped if no session initialization of its flow arrives in time, so that the data frames
     * of an unauthorized flow are not held for good.
     */
    @Test
    public void testHeldIncomingFrameIsDroppedWithoutASessionInitialization() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        BlockingQueue<Optional<Packet>> delivered = new LinkedBlockingQueue<>();

        manager.authorizeIncoming(this.payloadExchange(), delivered::add);

        Optional<Packet> packet = delivered.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        assertTrue(Objects.nonNull(packet) && packet.isEmpty(), "The held data frame is dropped after the timeout.");
        manager.close();
    }

    /**
     * The held data frames of a flow are delivered in the order of their arrival, and a data frame arriving while
     * others are held does not overtake them.
     */
    @Test
    public void testHeldIncomingFramesKeepTheirOrder() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        BlockingQueue<Integer> order = new LinkedBlockingQueue<>();

        for (int index = 0; index < 3; index++) {
            int position = index;
            manager.authorizeIncoming(this.payloadExchange(), packet -> order.add(packet.isPresent() ? position : -1));
        }
        manager.processMessage(this.sessionInitialization(grant(pattern(), this.scope, 60)));

        List<Integer> received = new ArrayList<>();
        for (int index = 0; index < 3; index++) {
            received.add(order.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        }
        assertEquals(List.of(0, 1, 2), received);
        manager.close();
    }

    /**
     * The number of held flows is bounded, so that the data frames of unauthorized flows cannot exhaust the memory of
     * a PEP. A data frame of a flow beyond the bound is dropped at once.
     */
    @Test
    public void testNumberOfHeldIncomingFlowsIsBounded() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        BlockingQueue<Optional<Packet>> dropped = new LinkedBlockingQueue<>();

        for (int flow = 0; flow < 64; flow++) {
            manager.authorizeIncoming(this.payloadExchange(specificPacket(20000 + flow)), packet -> {
            });
        }
        manager.authorizeIncoming(this.payloadExchange(specificPacket(30000)), dropped::add);

        Optional<Packet> packet = dropped.poll(100, TimeUnit.MILLISECONDS);
        assertTrue(Objects.nonNull(packet) && packet.isEmpty(), "A flow beyond the bound is dropped at once.");
        manager.close();
    }

    //
    // Outgoing session initializations and the data frame that triggers them
    //

    @Test
    public void testHeldFrameIsForwardedAfterMatchingVerification() throws Exception {
        AuthorizationManager manager = this.createManager(null, this.verificationAuthority);
        AccessDecision decision = grant(pattern(), this.nextHop, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        // The data frame finds no decision, triggers an access request, and is held
        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, packet())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        // The session initialization is held until the verifying PDP confirmed it
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());

        manager.processMessage(this.verification(decision));
        join(worker);
        join(frame);

        assertEquals(1, result.get().size(), "The held frame must be forwarded once the decision is verified.");
        assertEquals(this.nextHop, result.get().get(0).getDestination());
    }

    /**
     * A data frame that awaits a session initialization whose decisions are rejected is dropped, and the outcome of
     * the verification is not disclosed: the data frames that follow are dropped without a repeated access request
     * for as long as the negative verdict holds. Without that, the PEP would request an access decision per data
     * frame of the flow and thereby reveal the outcome to the issuing PDP.
     */
    @Test
    public void testRejectedDecisionSuppressesTheRepeatedAccessRequest() throws Exception {
        AuthorizationManager manager = this.createManager(null, this.verificationAuthority);
        AccessDecision decision = grant(pattern(), this.nextHop, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);

        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, packet())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, reject(decision)));
        join(worker);
        join(frame);
        assertTrue(result.get().isEmpty(), "The held frame must be dropped if its decision is unverifiable.");
        this.egress.clear();

        // The next data frame of the flow is dropped without any further message being sent
        assertTrue(authorizeOutgoing(manager, packet()).isEmpty());
        assertTrue(this.egress.isEmpty(), "A rejected access decision must not be requested again.");
    }

    /**
     * A verifying PDP that does not respond keeps the session initialization from becoming effective, as a PEP
     * enforces an access decision only if the PDP of its direction vouched for it.
     */
    @Test
    public void testUnreachableAuthorityDiscardsTheSessionInitialization() throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority, null);
        AccessDecision decision = grant(pattern(), this.scope, 60);

        manager.processMessage(this.sessionInitialization(decision));

        assertFalse(manager.authorizeIncoming(this.payloadExchange()).isPresent());
    }

    /**
     * A data frame that awaits a session initialization is released only once all access decisions of that session
     * initialization are installed, as its enforcement resolves the conflicts between all of them. The test holds a
     * frame that awaits a granting and a denying decision of one session initialization and delays the verification
     * of the denying one, so that releasing the frame prematurely would forward it although the session initialization
     * denies it.
     */
    @Test
    public void testHeldFrameIsReleasedAfterTheWholeSessionInitializationIsInstalled() throws Exception {
        AuthorizationManager manager = this.createManager(null, this.verificationAuthority);
        AccessDecision granting = grant(pattern(), this.nextHop, 60);
        AccessDecision denying = deny(pattern(), 60);
        AccessDecisionMessage message = this.sessionInitialization(granting, denying);

        // The data frame finds no decision, triggers an access request, and is held
        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, packet())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        // Both decisions are verified in one request, which the frame has to await
        Thread worker = startThread(() -> manager.processMessage(message));
        AccessControlMessage<?> request = this.pollEgress();
        assertInstanceOf(AccessVerificationRequestMessage.class, request);
        assertEquals(List.of(granting, denying), request.getPayload());

        manager.processMessage(this.verification(granting, denying));
        join(worker);
        join(frame);

        assertTrue(result.get().isEmpty(),
                "A denying decision of the session initialization must override the granting one.");
    }

    //
    // Decision enforcement for the two directions of a data frame flow
    //

    /**
     * An outgoing data frame is forwarded to each next hop of the access decision that grants it, so that a decision
     * permitting several recipients yields one payload exchange message per recipient.
     */
    @Test
    public void testOutgoingFrameIsForwardedToEachNextHop() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.GRANT,
                Set.of(this.nextHop, this.secondNextHop), Instant.now().plusSeconds(60));

        List<PayloadExchangeMessage> messages = this.establishOutgoingFlow(manager, decision);

        assertEquals(2, messages.size());
        assertEquals(Set.of(this.nextHop, this.secondNextHop),
                messages.stream().map(PayloadExchangeMessage::getDestination).collect(Collectors.toSet()));
    }

    /**
     * An incoming data frame is accepted only by a PEP that the granting access decision permits as a recipient. A
     * PEP that is not a next hop of the decision drops the data frame, even though the decision grants the flow.
     */
    @Test
    public void testIncomingFrameIsRejectedByAPepThatIsNoNextHop() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        manager.processMessage(this.sessionInitialization(grant(pattern(), this.nextHop, 60)));

        assertFalse(manager.authorizeIncoming(this.payloadExchange()).isPresent(),
                "A PEP must not accept the data frames of a flow it is no next hop of.");
    }

    /**
     * A session initialization contains one or multiple access decisions, all of which a PEP adds to its local
     * session state. A single session initialization therefore suffices to govern both directions of a bidirectional
     * exchange between two SAS devices.
     */
    @Test
    public void testSessionInitializationWithSeveralDecisionsInstallsAllOfThem() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);

        List<PayloadExchangeMessage> messages = this.establishOutgoingFlow(manager,
                grant(pattern(), this.scope, 60), grant(pattern(), this.nextHop, 60));

        assertTrue(manager.authorizeIncoming(this.payloadExchange()).isPresent(),
                "The decision naming this PEP as next hop governs the incoming data frames.");
        assertEquals(1, messages.size(),
                "The decision naming another PEP as next hop governs the outgoing data frames.");
    }

    /**
     * A PEP distinguishes the absence of an applicable access decision from the absence of an access decision. If it
     * holds a valid decision whose flow pattern matches the data frame but whose policy does not apply, no policy
     * applies to the frame, so that the frame is dropped without repeating the access request for it.
     */
    @Test
    public void testNonApplicableDecisionDropsOutgoingFrameWithoutAnAccessRequest() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.NOTAPPLICABLE, Set.of(),
                Instant.now().plusSeconds(60));
        assertTrue(this.establishOutgoingFlow(manager, decision).isEmpty(),
                "A frame without an applicable policy is dropped.");
        this.egress.clear();

        assertTrue(authorizeOutgoing(manager, packet()).isEmpty());
        assertTrue(this.egress.isEmpty(), "A matching decision must not trigger a repeated access request.");
    }

    /**
     * A denying access decision is enforced for its period of validity, so that the data frames of a denied flow are
     * dropped without an access request per data frame.
     */
    @Test
    public void testDenyingDecisionDropsOutgoingFrameWithoutAnAccessRequest() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        assertTrue(this.establishOutgoingFlow(manager, deny(pattern(), 60)).isEmpty());
        this.egress.clear();

        assertTrue(authorizeOutgoing(manager, packet()).isEmpty());
        assertTrue(this.egress.isEmpty(), "A retained denial must not trigger a repeated access request.");
    }

    //
    // Renewal of the access decisions of a flow ahead of their expiry
    //

    /**
     * A PEP renews the access decisions of a flow before they expire, and independently of the data frames of the
     * flow: a sparse flow would otherwise miss that period, so that the first data frame of a GOOSE burst would await
     * a session initialization.
     */
    @Test
    public void testFlowIsRenewedWithoutADataFrame() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.GRANT, this.nextHop,
                Instant.now().plusMillis(800));
        assertEquals(1, this.establishOutgoingFlow(manager, decision).size());

        assertInstanceOf(AccessRequestMessage.class, this.pollEgress(),
                "The flow has to be renewed without any further data frame.");
        assertTrue(Instant.now().isBefore(decision.getValidUntil()), "The flow has to be renewed before the expiry.");
    }

    /**
     * A data frame is not held while the access decision of its flow is renewed, as the decision is still valid. A
     * renewal therefore does not lie on the critical path of a data frame.
     */
    @Test
    public void testFrameIsForwardedWhileItsDecisionIsRenewed() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.GRANT, this.nextHop,
                Instant.now().plusMillis(800));
        assertEquals(1, this.establishOutgoingFlow(manager, decision).size());

        // The renewal is pending and remains unanswered, while the decision is about to expire
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        AtomicReference<Thread> forwardingThread = new AtomicReference<>();
        manager.authorizeOutgoing(packet(), messages -> forwardingThread.set(Thread.currentThread()));
        assertEquals(Thread.currentThread(), forwardingThread.get(), "The data frame must not be held.");
    }

    /**
     * A renewal that was answered is not repeated before the renewed decision is about to expire, so that a flow
     * costs one access request per renewal rather than one per data frame or per check of the renewal.
     */
    @Test
    public void testAnsweredRenewalIsNotRepeated() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.GRANT, this.nextHop,
                Instant.now().plusSeconds(60));
        assertEquals(1, this.establishOutgoingFlow(manager, decision).size());
        this.egress.clear();

        Instant renewalTime = decision.getValidUntil().minusMillis(100);
        manager.renewRequestedFlows(renewalTime);
        assertInstanceOf(AccessRequestMessage.class, this.egress.poll());
        manager.processMessage(this.sessionInitialization(grant(pattern(), this.nextHop, 120)));

        manager.renewRequestedFlows(renewalTime.plusSeconds(1));
        assertTrue(this.egress.isEmpty(), "A renewed decision must not be renewed again.");
    }

    /**
     * A renewal that was not answered is repeated at a bounded rate, as a PEP must neither give up on a lost message
     * nor flood a PDP at each check of the renewal.
     */
    @Test
    public void testUnansweredRenewalIsRepeatedAtABoundedRate() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.GRANT, this.nextHop,
                Instant.now().plusSeconds(60));
        assertEquals(1, this.establishOutgoingFlow(manager, decision).size());
        this.egress.clear();

        Instant renewalTime = decision.getValidUntil().minusMillis(150);
        manager.renewRequestedFlows(renewalTime);
        assertInstanceOf(AccessRequestMessage.class, this.egress.poll());
        manager.renewRequestedFlows(renewalTime.plusMillis(50));
        assertTrue(this.egress.isEmpty(), "A pending renewal must not be repeated at each check.");
        manager.renewRequestedFlows(renewalTime.plusMillis(100));
        assertInstanceOf(AccessRequestMessage.class, this.egress.poll(), "A lost renewal has to be repeated.");
    }

    /**
     * A flow that remains silent is no longer renewed, so that the access requests of a PEP are bounded by the flows
     * it actually enforces. Its next data frame performs an access request like the first one.
     */
    @Test
    public void testIdleFlowIsNotRenewed() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        AccessDecision decision = grant(pattern(), this.nextHop, 3600);
        assertEquals(1, this.establishOutgoingFlow(manager, decision).size());
        this.egress.clear();

        manager.renewRequestedFlows(decision.getValidUntil());

        assertTrue(this.egress.isEmpty(), "An idle flow must not be renewed.");
    }

    /**
     * The idle flow timeout is configurable, e.g. for an experiment whose every exchange has to start a flow anew. A
     * flow whose last data frame is older than the timeout is not renewed, whereas the default timeout renews it.
     */
    @Test
    public void testConfiguredIdleTimeoutEndsTheRenewal() throws Exception {
        AuthorizationManager shortTimeout = new AuthorizationManager(this.authorizationAuthority, this.scope, null, null,
                Duration.ofSeconds(1), this.authenticationClient, this.egress);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.GRANT, this.nextHop,
                Instant.now().plusSeconds(2));
        assertEquals(1, this.establishOutgoingFlow(shortTimeout, decision).size());
        this.egress.clear();

        shortTimeout.renewRequestedFlows(decision.getValidUntil().minusMillis(100));
        assertTrue(this.egress.isEmpty(), "A flow idle for longer than the configured timeout must not be renewed.");

        AuthorizationManager defaultTimeout = this.createManager(null, null);
        assertEquals(1, this.establishOutgoingFlow(defaultTimeout, decision).size());
        this.egress.clear();
        defaultTimeout.renewRequestedFlows(decision.getValidUntil().minusMillis(100));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress(), "The default timeout renews the flow.");
        shortTimeout.close();
        defaultTimeout.close();
    }

    /**
     * A renewal does not disclose the outcome of a verification: if the renewed access decision was rejected, the
     * flow is not renewed again before the negative verdict expires.
     */
    @Test
    public void testRejectedRenewalIsNotRepeated() throws Exception {
        AuthorizationManager manager = this.createManager(null, this.verificationAuthority);
        AccessDecision decision = grant(pattern(), this.nextHop, 60);
        AccessDecisionMessage message = this.sessionInitialization(decision);
        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, packet())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(decision));
        join(worker);
        join(frame);
        this.egress.clear();

        // The renewal states another authorization, which the verifying PDP rejects
        AccessDecision renewedDecision = grant(pattern(), this.secondNextHop, 120);
        AccessDecisionMessage renewal = this.sessionInitialization(renewedDecision);
        Thread renewalWorker = startThread(() -> manager.processMessage(renewal));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, reject(renewedDecision)));
        join(renewalWorker);
        this.egress.clear();

        manager.renewRequestedFlows(decision.getValidUntil().minusMillis(100));
        assertTrue(this.egress.isEmpty(), "A rejected access decision must not be requested again.");
    }

    //
    // Data frames awaiting the session initialization of their flow
    //

    /**
     * A flow that awaits its session initialization does not delay the other flows of a PEP. The data frames of a PEP
     * are received by a single thread, which would otherwise stall all flows for the duration of an access request.
     */
    @Test
    public void testParkedFlowDoesNotHoldOtherFlows() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        assertEquals(1, this.establishOutgoingFlow(manager, grant(pattern(), this.nextHop, 60)).size());
        this.egress.clear();

        // The first data frame of another flow is parked on the calling thread, whose access request stays unanswered
        AtomicReference<List<PayloadExchangeMessage>> parkedResult = new AtomicReference<>();
        manager.authorizeOutgoing(specificPacket(), parkedResult::set);
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
        assertNull(parkedResult.get(), "The data frame has to await the session initialization.");

        // The established flow is enforced on the calling thread in the meantime
        AtomicReference<Thread> forwardingThread = new AtomicReference<>();
        manager.authorizeOutgoing(packet(), messages -> forwardingThread.set(Thread.currentThread()));
        assertEquals(Thread.currentThread(), forwardingThread.get(), "The established flow must not be held.");
    }

    /**
     * The data frames of a flow await its session initialization together: they cause one access request, and they
     * are released in the order of their arrival, also if another data frame arrives during the release.
     */
    @Test
    public void testFramesOfAParkedFlowAreReleasedInOrderAfterOneRequest() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        List<Integer> released = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch allReleased = new CountDownLatch(3);
        for (int index = 0; index < 3; index++) {
            int frameIndex = index;
            manager.authorizeOutgoing(packet(), messages -> {
                released.add(frameIndex);
                allReleased.countDown();
            });
        }
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
        assertTrue(this.egress.isEmpty(), "A parked flow has to cause one access request.");

        manager.processMessage(this.sessionInitialization(grant(pattern(), this.nextHop, 60)));

        assertTrue(allReleased.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        assertEquals(List.of(0, 1, 2), released);
    }

    /**
     * A data frame arriving while the parked data frames of its flow are released does not overtake them, although
     * the access decision of the flow is available by then. The order of the data frames of a flow is thereby retained
     * across the access request.
     */
    @Test
    public void testFrameArrivingDuringTheReleaseDoesNotOvertakeParkedFrames() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        List<Integer> released = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch isReleasing = new CountDownLatch(1);
        CountDownLatch mayContinue = new CountDownLatch(1);
        CountDownLatch allReleased = new CountDownLatch(2);
        manager.authorizeOutgoing(packet(), messages -> {
            isReleasing.countDown();
            try {
                assertTrue(mayContinue.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            } catch (InterruptedException exception) {
                throw new AssertionError(exception);
            }
            released.add(0);
            allReleased.countDown();
        });
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
        manager.processMessage(this.sessionInitialization(grant(pattern(), this.nextHop, 60)));
        assertTrue(isReleasing.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));

        manager.authorizeOutgoing(packet(), messages -> {
            released.add(1);
            allReleased.countDown();
        });
        mayContinue.countDown();

        assertTrue(allReleased.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        assertEquals(List.of(0, 1), released);
    }

    /**
     * A session initialization releases the frames of the flow whose access request it answers only. A decision of a
     * general flow pattern matches other flows as well, but it does not state the decisions of their policies: a parked
     * frame released by it would be enforced using a policy set that excludes a denial of its own flow.
     */
    @Test
    public void testSessionInitializationOfAnotherFlowDoesNotReleaseAParkedFlow() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        CompletableFuture<List<PayloadExchangeMessage>> result = new CompletableFuture<>();
        manager.authorizeOutgoing(specificPacket(), result::complete);
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        manager.processMessage(this.sessionInitialization(pattern(), grant(pattern(), this.nextHop, 60)));
        Thread.sleep(100);
        assertFalse(result.isDone(), "The parked flow has to await its own session initialization.");

        manager.processMessage(this.sessionInitialization(specificPattern(), deny(specificPattern(), 60),
                grant(pattern(), this.nextHop, 60)));
        assertTrue(result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS).isEmpty(), "The denial of the flow has to be enforced.");
    }

    /**
     * A parked data frame that cannot be released does not affect the subsequent data frames of its flow, which would
     * otherwise remain parked for good.
     */
    @Test
    public void testFailingForwarderDoesNotBlockTheFlow() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        CompletableFuture<List<PayloadExchangeMessage>> result = new CompletableFuture<>();
        manager.authorizeOutgoing(packet(), messages -> {
            throw new IllegalStateException("Forwarding failed.");
        });
        manager.authorizeOutgoing(packet(), result::complete);
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());

        manager.processMessage(this.sessionInitialization(grant(pattern(), this.nextHop, 60)));

        assertEquals(1, result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS).size());
    }

    /**
     * A failure does not end the renewal, as it is a periodic task that an exception would cancel silently.
     */
    @Test
    public void testRenewalSurvivesAFailure() throws Exception {
        NoOperationAuthenticator authenticator = new NoOperationAuthenticator();
        AtomicInteger signedMessages = new AtomicInteger();
        AuthenticationClient failingClient = new AuthenticationClient(this.authorizationAuthority, authenticator,
                this.egress) {
            @Override
            public Optional<AccessControlMessage<?>> signMessage(AccessControlMessage<?> message) {
                if (signedMessages.incrementAndGet() == 1) {
                    throw new IllegalStateException("Signing failed.");
                }
                return super.signMessage(message);
            }
        };
        NoOperationAuthenticator remote = remoteAuthenticator();
        failingClient.processMessage(new KeyExchangeMessage(this.authorizationAuthority, this.scope, null,
                new EncodedKey(NoOperationAuthenticator.ALGORITHM_IDENTIFIER,
                        remote.getVerificationKey().getEncoded())).sign(remote));
        this.egress.clear();
        AuthorizationManager manager = new AuthorizationManager(this.authorizationAuthority, this.scope, failingClient,
                this.egress);
        AccessDecision decision = new AccessDecision(pattern(), AccessDecision.Action.GRANT, this.nextHop,
                Instant.now().plusMillis(600));
        assertEquals(1, this.establishOutgoingFlow(manager, decision).size());

        assertInstanceOf(AccessRequestMessage.class, this.pollEgress(), "The renewal has to continue after a failure.");
        assertTrue(signedMessages.get() >= 2);
        manager.close();
    }

    /**
     * A PEP reaching the bound of retained flows removes the least recently used flow rather than all of them, so that
     * the flows it actually enforces keep their renewal and no frame of them awaits an access request.
     */
    @Test
    public void testBoundOfRetainedFlowsRemovesTheLeastRecentFlow() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        assertEquals(1, this.establishOutgoingFlow(manager, grant(pattern(), this.nextHop, 60)).size());
        for (int port = 0; port < AuthorizationManager.MAX_REQUESTED_FLOWS; port++) {
            Packet flowPacket = specificPacket(port + 2000);
            AccessRequestPattern flowPattern = PatternFactory.derivePatternFrom(flowPacket);
            if (port == AuthorizationManager.MAX_REQUESTED_FLOWS - 1) {
                // The established flow is used before the bound is exceeded, so that the oldest flow is another one
                authorizeOutgoing(manager, packet());
                this.egress.clear();
            }
            CompletableFuture<List<PayloadExchangeMessage>> result = new CompletableFuture<>();
            manager.authorizeOutgoing(flowPacket, result::complete);
            assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
            manager.processMessage(this.sessionInitialization(flowPattern, grant(flowPattern, this.nextHop, 60)));
            result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        }
        this.egress.clear();

        AtomicReference<Thread> forwardingThread = new AtomicReference<>();
        manager.authorizeOutgoing(packet(), messages -> forwardingThread.set(Thread.currentThread()));

        assertEquals(Thread.currentThread(), forwardingThread.get(), "The used flow has to remain established.");
        manager.close();
    }

    /**
     * A PEP enforcing thousands of flows at a time retains all of them, so that the second data frame of each flow
     * finds its cached access decisions instead of awaiting another access request.
     */
    @Test
    public void testThousandsOfFlowsAreNotRequestedAgain() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        int flowCount = 5000;
        for (int port = 0; port < flowCount; port++) {
            Packet flowPacket = specificPacket(port + 2000);
            AccessRequestPattern flowPattern = PatternFactory.derivePatternFrom(flowPacket);
            CompletableFuture<List<PayloadExchangeMessage>> result = new CompletableFuture<>();
            manager.authorizeOutgoing(flowPacket, result::complete);
            assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
            manager.processMessage(this.sessionInitialization(flowPattern, grant(flowPattern, this.nextHop, 60)));
            assertEquals(1, result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS).size());
        }
        this.egress.clear();

        for (int port = 0; port < flowCount; port++) {
            AtomicReference<Thread> forwardingThread = new AtomicReference<>();
            manager.authorizeOutgoing(specificPacket(port + 2000), messages -> forwardingThread.set(Thread.currentThread()));
            assertEquals(Thread.currentThread(), forwardingThread.get(), "Each flow has to remain established.");
        }
        assertTrue(this.egress.isEmpty(), "No flow must be requested again.");
        manager.close();
    }

    /**
     * The parked data frames of a flow are dropped if no session initialization arrives, so that a PEP fails closed
     * if the PDP is unreachable, and no flow remains parked.
     */
    @Test
    public void testParkedFramesAreDroppedWithoutASessionInitialization() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        CompletableFuture<List<PayloadExchangeMessage>> result = new CompletableFuture<>();
        manager.authorizeOutgoing(packet(), result::complete);

        assertTrue(result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS).isEmpty());

        // The next data frame parks the flow anew rather than joining the released one
        CompletableFuture<List<PayloadExchangeMessage>> nextResult = new CompletableFuture<>();
        manager.authorizeOutgoing(packet(), nextResult::complete);
        this.egress.clear();
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
        manager.processMessage(this.sessionInitialization(grant(pattern(), this.nextHop, 60)));
        assertEquals(1, nextResult.get(TIMEOUT_SECONDS, TimeUnit.SECONDS).size());
    }

    /**
     * The number of parked flows is bounded, so that a PEP receiving a new flow per data frame neither floods a PDP
     * with access requests nor exhausts its threads. A data frame exceeding the bound is dropped.
     */
    @Test
    public void testNumberOfParkedFlowsIsBounded() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        int droppedFrames = 0;
        for (int port = 0; port < 100; port++) {
            AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
            manager.authorizeOutgoing(specificPacket(port), result::set);
            droppedFrames += Objects.nonNull(result.get()) ? 1 : 0;
        }

        assertEquals(36, droppedFrames, "The flows exceeding the bound of 64 parked flows have to be dropped.");
        manager.close();
    }

    /**
     * The number of parked data frames is bounded, so that a flow whose access request stays unanswered cannot exhaust
     * the memory of a PEP. A data frame exceeding the bound is dropped.
     */
    @Test
    public void testNumberOfParkedFramesIsBounded() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);
        Packet packet = packet();
        AtomicInteger droppedFrames = new AtomicInteger();
        Thread currentThread = Thread.currentThread();
        for (int index = 0; index < 8200; index++) {
            manager.authorizeOutgoing(packet, messages -> {
                if (Thread.currentThread() == currentThread) {
                    droppedFrames.incrementAndGet();
                }
            });
        }
        assertTrue(droppedFrames.get() > 0, "The data frames exceeding the bound have to be dropped.");
        manager.close();
    }

    /**
     * An access request is performed for the first data frame of a flow even if an access decision of another flow
     * already matches that data frame. A PEP would otherwise enforce the policy set of whichever flow happened to be
     * requested first: a denial that excludes this flow from a more generally granted one would never reach it, so
     * that the same policy set would grant or deny a flow depending on the order of the access requests.
     */
    @Test
    public void testFlowIsRequestedAlthoughADecisionOfAnotherFlowMatchesIt() throws Exception {
        AuthorizationManager manager = this.createManager(null, null);

        // The flow of the Ethernet pattern is established, whose granting decision also matches the UDP flow below
        assertEquals(1, this.establishOutgoingFlow(manager, grant(pattern(), this.nextHop, 60)).size());
        this.egress.clear();

        // A data frame of the UDP flow triggers the access request of its own flow, which is denied
        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, specificPacket())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress(),
                "The first data frame of a flow has to trigger an access request for that flow.");
        manager.processMessage(this.sessionInitialization(specificPattern(), deny(specificPattern(), 60),
                grant(pattern(), this.nextHop, 60)));
        join(frame);

        assertTrue(result.get().isEmpty(), "The denial of the requested flow has to be enforced.");
    }

    //
    // Test fixture
    //

    private AuthorizationManager createManager(InetAddress incoming, InetAddress outgoing) {
        return new AuthorizationManager(this.authorizationAuthority, this.scope, incoming, outgoing,
                this.authenticationClient, this.egress);
    }

    private static AccessRequestPattern pattern() {
        return new EthernetPattern(SOURCE_MAC, DESTINATION_MAC, EtherType.IPV4);
    }

    private static Packet packet() {
        return new EthernetPacket.Builder()
                .srcAddr(SOURCE_MAC)
                .dstAddr(DESTINATION_MAC)
                .type(EtherType.IPV4)
                .paddingAtBuild(true)
                .build();
    }

    private static AccessRequestPattern specificPattern() throws UnknownHostException {
        return PatternFactory.derivePatternFrom(specificPacket());
    }

    /**
     * Builds a data frame of a UDP flow between the two devices of {@link #packet()}, whose access request pattern
     * is therefore more specific than the Ethernet pattern of that data frame.
     */
    private static Packet specificPacket() {
        return specificPacket(10000);
    }

    private static Packet specificPacket(int destinationPort) {
        try {
            return new EthernetPacket.Builder()
                    .srcAddr(SOURCE_MAC)
                    .dstAddr(DESTINATION_MAC)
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
                                    .dstPort(new UdpPort((short) destinationPort, "SABAAC"))))
                    .build();
        } catch (UnknownHostException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private static AccessDecision grant(AccessRequestPattern pattern, InetAddress nextHop, long validitySeconds) {
        return new AccessDecision(pattern, AccessDecision.Action.GRANT, nextHop,
                Instant.now().plusSeconds(validitySeconds));
    }

    private static AccessDecision deny(AccessRequestPattern pattern, long validitySeconds) {
        return new AccessDecision(pattern, AccessDecision.Action.DENY, Set.of(),
                Instant.now().plusSeconds(validitySeconds));
    }

    private PayloadExchangeMessage payloadExchange() {
        return this.payloadExchange(packet());
    }

    private PayloadExchangeMessage payloadExchange(Packet packet) {
        return new PayloadExchangeMessage(this.authorizationAuthority, this.scope, null, packet);
    }

    /**
     * Processes a session initialization whose decisions the verifying PDP confirms.
     */
    private void verifySessionInitialization(AuthorizationManager manager, AccessRequestPattern requestPattern,
                                             AccessDecision... decisions) throws Exception {
        AccessDecisionMessage message = this.sessionInitialization(requestPattern, decisions);
        Thread worker = startThread(() -> manager.processMessage(message));
        assertInstanceOf(AccessVerificationRequestMessage.class, this.pollEgress());
        manager.processMessage(this.verification(this.verificationAuthority, requestPattern,
                Stream.of(decisions).map(this::confirm).toArray(AccessDecisionVerdict[]::new)));
        join(worker);
        this.egress.clear();
    }

    private AccessDecisionMessage sessionInitialization(AccessDecision... decisions) throws Exception {
        return this.sessionInitialization(pattern(), decisions);
    }

    private AccessDecisionMessage sessionInitialization(AccessRequestPattern requestPattern,
                                                        AccessDecision... decisions) throws Exception {
        return new AccessDecisionMessage(this.authorizationAuthority, this.scope, null, requestPattern,
                List.of(decisions)).sign(remoteAuthenticator());
    }

    private AccessVerificationMessage verification(AccessDecision... decisions) throws Exception {
        AccessDecisionVerdict[] verdicts = Stream.of(decisions).map(this::confirm)
                .toArray(AccessDecisionVerdict[]::new);
        return this.verification(this.verificationAuthority, verdicts);
    }

    private AccessVerificationMessage verification(InetAddress source, AccessDecisionVerdict... verdicts)
            throws Exception {
        return this.verification(source, pattern(), verdicts);
    }

    private AccessVerificationMessage verification(InetAddress source, AccessRequestPattern requestPattern,
                                                   AccessDecisionVerdict... verdicts) throws Exception {
        return new AccessVerificationMessage(source, this.scope, null, requestPattern, List.of(verdicts))
                .sign(remoteAuthenticator());
    }

    private AccessDecisionVerdict confirm(AccessDecision decision) {
        return new AccessDecisionVerdict(decision, true, Instant.now().plusSeconds(60));
    }

    private AccessDecisionVerdict reject(AccessDecision decision) {
        return new AccessDecisionVerdict(decision, false, Instant.now().plusSeconds(60));
    }

    private void seedVerifier(InetAddress host) throws InvalidKeyException, SignatureException {
        NoOperationAuthenticator remote = remoteAuthenticator();
        EncodedKey encodedKey = new EncodedKey(NoOperationAuthenticator.ALGORITHM_IDENTIFIER,
                remote.getVerificationKey().getEncoded());
        this.authenticationClient.processMessage(
                new KeyExchangeMessage(host, this.scope, null, encodedKey).sign(remote));
    }

    private static NoOperationAuthenticator remoteAuthenticator() {
        NoOperationAuthenticator authenticator = new NoOperationAuthenticator();
        authenticator.initializeKeyPair();
        return authenticator;
    }

    /**
     * Processes a session initialization of a granting decision for this PEP and a denying decision of an equal flow
     * pattern, where the PDP verifying the incoming direction either confirms or rejects the denial while the PDP
     * verifying the outgoing direction confirms everything.
     *
     * @param confirmDenial whether the PDP of the incoming direction confirms the denying access decision
     * @return {@code true} if an incoming data frame of the flow is accepted afterwards, {@code false} otherwise.
     */
    private boolean isIncomingFrameAccepted(boolean confirmDenial) throws Exception {
        AuthorizationManager manager = this.createManager(this.verificationAuthority,
                this.secondVerificationAuthority);
        AccessDecision grant = grant(pattern(), this.scope, 60);
        AccessDecision denial = deny(pattern(), 60);
        AccessDecisionMessage message = this.sessionInitialization(grant, denial);

        Thread worker = startThread(() -> manager.processMessage(message));
        for (int request = 0; request < 2; request++) {
            AccessControlMessage<?> verificationRequest = this.pollEgress();
            InetAddress authority = verificationRequest.getDestination();
            AccessDecisionVerdict[] verdicts = ((AccessVerificationRequestMessage) verificationRequest).getPayload()
                    .stream()
                    .map(decision -> decision.isDenying() && !confirmDenial
                            && authority.equals(this.verificationAuthority)
                            ? this.reject(decision) : this.confirm(decision))
                    .toArray(AccessDecisionVerdict[]::new);
            manager.processMessage(this.verification(authority, verdicts));
        }
        join(worker);
        return manager.authorizeIncoming(this.payloadExchange()).isPresent();
    }

    /**
     * Authorizes an outgoing data frame and awaits the outcome, which a parked data frame only receives once the
     * session initialization of its flow arrived.
     */
    private static List<PayloadExchangeMessage> authorizeOutgoing(AuthorizationManager manager, Packet packet) {
        CompletableFuture<List<PayloadExchangeMessage>> result = new CompletableFuture<>();
        manager.authorizeOutgoing(packet, result::complete);
        try {
            return result.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException | ExecutionException | TimeoutException exception) {
            throw new AssertionError("The data frame must be enforced.", exception);
        }
    }

    /**
     * Establishes an outgoing flow the way the protocol does: a data frame of the flow triggers the access request,
     * the session initialization answers it, and the data frame is enforced from the decisions it contains. An
     * access request is performed once per flow, so that a decision installed without a request of its flow does
     * not authorize the data frames of that flow.
     *
     * @param manager   the authorization manager under test
     * @param decisions the access decisions of the session initialization
     * @return the payload exchange messages that the triggering data frame yielded.
     */
    private List<PayloadExchangeMessage> establishOutgoingFlow(AuthorizationManager manager,
                                                               AccessDecision... decisions) throws Exception {
        AccessDecisionMessage message = this.sessionInitialization(decisions);
        AtomicReference<List<PayloadExchangeMessage>> result = new AtomicReference<>();
        Thread frame = startThread(() -> result.set(authorizeOutgoing(manager, packet())));
        assertInstanceOf(AccessRequestMessage.class, this.pollEgress());
        manager.processMessage(message);
        join(frame);
        return result.get();
    }

    private AccessControlMessage<?> pollVerificationRequest(InetAddress destination) throws InterruptedException {
        // Requests repeated to another PDP are skipped, as a pending verification is retried every 250 milliseconds.
        for (AccessControlMessage<?> message = this.pollEgress(); Objects.nonNull(message); message = this.pollEgress()) {
            if (message instanceof AccessVerificationRequestMessage && destination.equals(message.getDestination())) {
                return message;
            }
        }
        throw new AssertionError("No verification request was sent to " + destination.getHostAddress());
    }

    private AccessControlMessage<?> pollEgress() throws InterruptedException {
        return this.egress.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
    }

    private static Thread startThread(Runnable runnable) {
        Thread thread = new Thread(runnable);
        thread.start();
        return thread;
    }

    private static void join(Thread thread) throws InterruptedException {
        thread.join(TimeUnit.SECONDS.toMillis(TIMEOUT_SECONDS));
        assertFalse(thread.isAlive(), "The processing thread must terminate.");
    }
}
