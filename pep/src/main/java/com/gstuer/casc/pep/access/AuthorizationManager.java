package com.gstuer.casc.pep.access;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessDecisionVerdict;
import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.DecisionCache;
import com.gstuer.casc.common.DecisionResolver.DecisionResolution;
import com.gstuer.casc.common.concurrency.RequestableAccessDecision;
import com.gstuer.casc.common.concurrency.RequestableAccessVerification;
import com.gstuer.casc.common.concurrency.exception.RequestTimeoutException;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AccessDecisionMessage;
import com.gstuer.casc.common.message.AccessRequestMessage;
import com.gstuer.casc.common.message.AccessVerificationMessage;
import com.gstuer.casc.common.message.PayloadExchangeMessage;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.pattern.PatternFactory;
import org.pcap4j.packet.Packet;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.TemporalAmount;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Collectors;

public class AuthorizationManager {
    // Exceeds the number of flows a PEP enforces at a time, as a retained flow that is removed although it is active
    // is requested again for each of its data frames while it is not retained.
    static final int MAX_REQUESTED_FLOWS = 16384;
    private static final int MAX_PARKED_FLOWS = 64;
    private static final int MAX_PARKED_FRAMES = 8192;
    private static final long RENEWAL_CHECK_PERIOD_MILLISECONDS = 50;
    // Exceeds the time a session initialization takes to reach a next hop and be verified there.
    private static final Duration INCOMING_HOLD_TIMEOUT = Duration.ofSeconds(1);

    // Shorter than the time a PDP renews its access decisions before they expire, and allows for one repeated request.
    private final TemporalAmount RENEWAL_MARGIN = Duration.ofMillis(200);
    private final TemporalAmount RENEWAL_RETRY_PERIOD = Duration.ofMillis(100);
    /**
     * The default time after its last data frame until a flow is no longer renewed. It exceeds the pause of a flow
     * that is silent in normal operation, e.g. the heartbeat of a GOOSE publisher.
     */
    public static final Duration DEFAULT_IDLE_FLOW_TIMEOUT = Duration.ofMinutes(5);
    private final TemporalAmount UNREACHABLE_AUTHORITY_BACKOFF = Duration.ofSeconds(1);

    private final InetAddress authorizationAuthority;
    private final InetAddress authorizationScope;
    private final InetAddress incomingVerificationAuthority;
    private final InetAddress outgoingVerificationAuthority;
    private final Duration idleFlowTimeout;
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> messageEgress;
    private final ConcurrentMap<AccessRequestPattern, RequestableAccessDecision> requestedDecisions;
    private final ConcurrentMap<PendingVerification, RequestableAccessVerification> requestedVerifications;
    private final ConcurrentMap<RetainedVerification, Map<AccessDecision.Authorization, AccessDecisionVerdict>>
            retainedVerdicts;
    private final ConcurrentMap<AccessRequestPattern, Instant> suppressedRequests;
    private final ConcurrentMap<AccessRequestPattern, RequestedFlow> requestedFlows;
    private final ConcurrentMap<AccessRequestPattern, Queue<ParkedFrame>> parkedFlows;
    private final ConcurrentMap<AccessRequestPattern, List<AccessDecision>> limitedSessions;
    private final Set<AccessRequestPattern> renewedVerdicts;
    private final AtomicInteger parkedFrameCount;
    private final ConcurrentMap<AccessRequestPattern, HeldFlow> heldIncomingFlows;
    private final AtomicInteger heldIncomingFrameCount;
    private final Object incomingReleaseLock = new Object();
    private final ExecutorService parkedFlowExecutor;
    private final ScheduledExecutorService renewalExecutor;
    private final ConcurrentMap<AccessRequestPattern, DecisionCache> outgoingDecisions;
    private final ConcurrentMap<AccessRequestPattern, DecisionCache> incomingDecisions;

    public AuthorizationManager(InetAddress authorizationAuthority,
                                InetAddress authorizationScope,
                                AuthenticationClient authenticationClient,
                                BlockingQueue<AccessControlMessage<?>> messageEgress) {
        this(authorizationAuthority, authorizationScope, null, null, authenticationClient, messageEgress);
    }

    /**
     * Constructs a new {@link AuthorizationManager authorization manager}.
     *
     * @param authorizationAuthority        the address of the PDP that issues the session initializations
     * @param authorizationScope            the address of this PEP, used to tell incoming from outgoing decisions
     * @param incomingVerificationAuthority the address of the PDP against which access decisions for incoming
     *                                      traffic are verified, or {@code null} to accept them unverified
     * @param outgoingVerificationAuthority the address of the PDP against which access decisions for outgoing
     *                                      traffic are verified, or {@code null} to accept them unverified
     * @param authenticationClient          the authentication client used to sign and verify messages
     * @param messageEgress                 the queue of outbound access control messages
     */
    public AuthorizationManager(InetAddress authorizationAuthority,
                                InetAddress authorizationScope,
                                InetAddress incomingVerificationAuthority,
                                InetAddress outgoingVerificationAuthority,
                                AuthenticationClient authenticationClient,
                                BlockingQueue<AccessControlMessage<?>> messageEgress) {
        this(authorizationAuthority, authorizationScope, incomingVerificationAuthority, outgoingVerificationAuthority,
                DEFAULT_IDLE_FLOW_TIMEOUT, authenticationClient, messageEgress);
    }

    /**
     * Constructs a new {@link AuthorizationManager authorization manager} with a given idle flow timeout.
     *
     * @param authorizationAuthority        the address of the PDP that issues the session initializations
     * @param authorizationScope            the address of this PEP, used to tell incoming from outgoing decisions
     * @param incomingVerificationAuthority the address of the PDP against which access decisions for incoming
     *                                      traffic are verified, or {@code null} to accept them unverified
     * @param outgoingVerificationAuthority the address of the PDP against which access decisions for outgoing
     *                                      traffic are verified, or {@code null} to accept them unverified
     * @param idleFlowTimeout               the time after its last data frame until a flow is no longer renewed
     * @param authenticationClient          the authentication client used to sign and verify messages
     * @param messageEgress                 the queue of outbound access control messages
     */
    public AuthorizationManager(InetAddress authorizationAuthority,
                                InetAddress authorizationScope,
                                InetAddress incomingVerificationAuthority,
                                InetAddress outgoingVerificationAuthority,
                                Duration idleFlowTimeout,
                                AuthenticationClient authenticationClient,
                                BlockingQueue<AccessControlMessage<?>> messageEgress) {
        if (idleFlowTimeout.isNegative() || idleFlowTimeout.isZero()) {
            throw new IllegalArgumentException("The idle flow timeout must be positive.");
        }
        this.idleFlowTimeout = idleFlowTimeout;
        this.authorizationAuthority = Objects.requireNonNull(authorizationAuthority);
        this.authorizationScope = Objects.requireNonNull(authorizationScope);
        this.incomingVerificationAuthority = incomingVerificationAuthority;
        this.outgoingVerificationAuthority = outgoingVerificationAuthority;
        this.authenticationClient = Objects.requireNonNull(authenticationClient);
        this.messageEgress = Objects.requireNonNull(messageEgress);
        this.requestedDecisions = new ConcurrentHashMap<>();
        this.requestedVerifications = new ConcurrentHashMap<>();
        this.retainedVerdicts = new ConcurrentHashMap<>();
        this.suppressedRequests = new ConcurrentHashMap<>();
        this.requestedFlows = new ConcurrentHashMap<>();
        this.parkedFlows = new ConcurrentHashMap<>();
        this.limitedSessions = new ConcurrentHashMap<>();
        this.renewedVerdicts = ConcurrentHashMap.newKeySet();
        this.parkedFrameCount = new AtomicInteger();
        this.heldIncomingFlows = new ConcurrentHashMap<>();
        this.heldIncomingFrameCount = new AtomicInteger();
        this.outgoingDecisions = new ConcurrentHashMap<>();
        this.incomingDecisions = new ConcurrentHashMap<>();

        ThreadFactory daemonThreadFactory = runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        };
        this.parkedFlowExecutor = Executors.newCachedThreadPool(daemonThreadFactory);
        this.renewalExecutor = Executors.newSingleThreadScheduledExecutor(daemonThreadFactory);
        this.renewalExecutor.scheduleWithFixedDelay(this::renewAccessDecisions, RENEWAL_CHECK_PERIOD_MILLISECONDS,
                RENEWAL_CHECK_PERIOD_MILLISECONDS, TimeUnit.MILLISECONDS);
    }

    /**
     * Stops the renewal of the access decisions and the release of the parked data frames.
     */
    public void close() {
        this.renewalExecutor.shutdownNow();
        this.parkedFlowExecutor.shutdownNow();
    }

    /**
     * Authorizes an outgoing data frame by resolving the access decisions that a session initialization delivered for
     * its flow. An
     * outgoing data frame is forwarded to each next hop of the resolved decision, so that one payload exchange
     * message per next hop results.
     * <p>
     * A data frame of a flow without current access decisions is parked until the session initialization of that
     * flow arrives, together with the subsequent data frames of the flow, whose order is retained. The calling thread
     * is not held, so that a flow awaiting its access decisions does not delay any other flow of this PEP.
     *
     * @param packet    the outgoing data frame
     * @param forwarder receives the payload exchange messages to be sent, which are empty if the data frame has to be
     *                  dropped. It is called by the calling thread unless the data frame is parked.
     */
    public void authorizeOutgoing(Packet packet, Consumer<List<PayloadExchangeMessage>> forwarder) {
        AccessRequestPattern pattern = PatternFactory.derivePatternFrom(packet);

        // A data frame must not overtake the parked data frames of its flow
        if (!this.parkedFlows.isEmpty() && this.parkedFlows.containsKey(pattern)) {
            this.parkFrame(pattern, new ParkedFrame(packet, forwarder));
            return;
        }

        Instant now = Instant.now();
        Optional<DecisionResolution> optionalResolution = this.getResolution(Direction.OUTGOING, pattern, now);
        RequestedFlow flow = this.requestedFlows.get(pattern);
        if (Objects.nonNull(flow)) {
            flow.lastFrame = now;
        }

        if (this.isRequestRequired(pattern, flow, optionalResolution, now)) {
            // No current access decision was requested for the flow -> Request one from the authorization authority
            this.parkFrame(pattern, new ParkedFrame(packet, forwarder));
            return;
        }
        forwarder.accept(constructMessages(packet, optionalResolution));
    }

    /**
     * Renews the access decisions and the verdicts that are about to expire. A failure must not end the renewal, as an
     * exception would cancel this periodic task silently and all flows would lose their access decisions.
     */
    private void renewAccessDecisions() {
        try {
            Instant now = Instant.now();
            this.renewRequestedFlows(now);
            this.renewVerdicts(now);
            this.dropStaleIncomingFrames(now);
            this.removeExpiredState();
        } catch (RuntimeException exception) {
            System.err.printf("[AC] Renewal of the access decisions failed: %s\n", exception);
        }
    }

    /**
     * Requests the access decisions of the flows whose decisions are about to expire, so that a data frame always
     * finds a current decision and a renewal never holds a data frame. The renewal does not depend on the data frames
     * of a flow, as a flow that is sparse in normal operation would miss the period before the expiry of its decision,
     * so that the data frame that follows, e.g. the first frame of a GOOSE burst, would await a session initialization.
     * The flows that remain silent are no longer renewed.
     *
     * @param now the current point in time
     */
    void renewRequestedFlows(Instant now) {
        Instant deadline = now.plus(RENEWAL_MARGIN);
        Instant oldestFrame = now.minus(this.idleFlowTimeout);
        this.requestedFlows.values().removeIf(flow -> flow.lastFrame.isBefore(oldestFrame));
        this.requestedFlows.forEach((pattern, flow) -> {
            boolean isDue = !deadline.isBefore(flow.validUntil)
                    && (Objects.isNull(flow.lastRenewal) || !now.isBefore(flow.lastRenewal.plus(RENEWAL_RETRY_PERIOD)));
            if (isDue && !this.parkedFlows.containsKey(pattern) && !this.isRequestSuppressed(pattern)) {
                flow.lastRenewal = now;
                this.authenticationClient.signMessage(new AccessRequestMessage(this.authorizationAuthority, null, pattern))
                        .ifPresent(this.messageEgress::offer);
            }
        });
    }

    /**
     * Verifies the session initializations anew whose verdicts limit an access decision and are about to expire, so
     * that the decision outlives the verdict if the verifying PDP still vouches for it. A PEP does so independently of
     * the session initializations it receives, as a next hop receives them only when the requesting PEP renews the
     * decision. A session initialization is verified as a whole, and only while all of its decisions are valid, as
     * one that is about to expire is replaced by the renewal of the flow.
     *
     * @param now the current point in time
     */
    void renewVerdicts(Instant now) {
        Instant deadline = now.plus(RENEWAL_MARGIN);
        this.limitedSessions.values().removeIf(decisions -> decisions.stream()
                .noneMatch(decision -> deadline.isBefore(decision.getValidUntil())));
        this.limitedSessions.forEach((requestPattern, decisions) -> {
            boolean isRenewable = decisions.stream().allMatch(decision -> deadline.isBefore(decision.getValidUntil()));
            boolean isDue = this.getVerificationAuthorities(decisions).stream()
                    .map(authority -> this.retainedVerdicts.get(new RetainedVerification(authority, requestPattern)))
                    .filter(Objects::nonNull)
                    .anyMatch(verdicts -> decisions.stream().anyMatch(decision -> {
                        AccessDecisionVerdict verdict = verdicts.get(decision.getAuthorization());
                        return Objects.nonNull(verdict) && verdict.isVerified()
                                && decision.getValidUntil().isAfter(verdict.getValidUntil())
                                && !deadline.isBefore(verdict.getValidUntil());
                    }));
            if (isRenewable && isDue && this.renewedVerdicts.add(requestPattern)) {
                this.parkedFlowExecutor.execute(() -> {
                    try {
                        this.installDecisions(requestPattern, decisions);
                    } finally {
                        this.renewedVerdicts.remove(requestPattern);
                    }
                });
            }
        });
    }

    /**
     * Removes the access decisions and verdicts of the flows whose period of validity has elapsed, so that a PEP
     * enforcing many short-lived flows cannot exhaust its memory.
     */
    private void removeExpiredState() {
        for (ConcurrentMap<AccessRequestPattern, DecisionCache> flowDecisions : List.of(this.outgoingDecisions,
                this.incomingDecisions)) {
            flowDecisions.keySet().forEach(pattern -> flowDecisions.computeIfPresent(pattern,
                    (key, cache) -> cache.hasValidDecision() ? cache : null));
        }
        this.retainedVerdicts.values().removeIf(verdicts -> verdicts.values().stream()
                .noneMatch(AccessDecisionVerdict::isValid));
    }

    /**
     * Authorizes an incoming data frame and hands it to the deliverer once its flow is authorized. A data frame of a
     * flow without access decisions is held until the session initialization of that flow is processed, together with
     * the subsequent data frames of the flow, whose order is retained: the PDP sends the session initialization to the
     * requesting PEP and to the next hops at the same time, so that the first data frame of a flow may arrive at a next
     * hop before its session initialization, in particular if the next hop verifies the session initialization. A held
     * data frame is dropped if no session initialization arrives in time. The number of held flows and data frames is
     * bounded, so that the data frames of unauthorized flows can neither exhaust the memory of a PEP nor be held
     * beyond the bound.
     *
     * @param message   the payload exchange message carrying the incoming data frame
     * @param deliverer receives the data frame to be delivered, or an empty optional if it has to be dropped. It is
     *                  called by the calling thread unless the data frame is held.
     */
    public void authorizeIncoming(PayloadExchangeMessage message, Consumer<Optional<Packet>> deliverer) {
        if (!message.hasPayload()) {
            deliverer.accept(Optional.empty());
            return;
        }
        AccessRequestPattern pattern = PatternFactory.derivePatternFrom(message.getPayload());

        // A data frame must not overtake the held data frames of its flow
        if (this.heldIncomingFlows.isEmpty() || !this.heldIncomingFlows.containsKey(pattern)) {
            Optional<DecisionResolution> resolution = this.getResolution(Direction.INCOMING, pattern, Instant.now());
            if (resolution.isPresent()) {
                deliverer.accept(this.constructDelivery(message, resolution));
                return;
            }
        }
        this.holdIncomingFrame(pattern, new HeldFrame(message, deliverer));

        // The session initialization may have been processed while the data frame was being held
        if (this.getResolution(Direction.INCOMING, pattern, Instant.now()).isPresent()) {
            this.releaseIncomingFrames(pattern);
        }
    }

    private void holdIncomingFrame(AccessRequestPattern pattern, HeldFrame frame) {
        if (this.heldIncomingFrameCount.get() >= MAX_PARKED_FRAMES) {
            frame.deliverer().accept(Optional.empty());
            return;
        }
        AtomicBoolean isHeld = new AtomicBoolean();
        this.heldIncomingFlows.compute(pattern, (key, flow) -> {
            if (Objects.isNull(flow)) {
                if (this.heldIncomingFlows.size() >= MAX_PARKED_FLOWS) {
                    return null;
                }
                flow = new HeldFlow(Instant.now(), new ArrayDeque<>());
            }
            flow.frames().add(frame);
            this.heldIncomingFrameCount.incrementAndGet();
            isHeld.set(true);
            return flow;
        });
        if (!isHeld.get()) {
            frame.deliverer().accept(Optional.empty());
        }
    }

    /**
     * Releases the held data frames of a flow after its session initialization was processed, in the order of their
     * arrival, whether or not its access decisions became effective: a released data frame resolves the decisions
     * available afterwards and is dropped if none grants it.
     *
     * @param pattern the access request pattern of the flow
     */
    private void releaseIncomingFrames(AccessRequestPattern pattern) {
        // Serialized, so that two releases of the same flow cannot reorder its data frames
        synchronized (this.incomingReleaseLock) {
            HeldFlow flow = this.heldIncomingFlows.remove(pattern);
            if (Objects.isNull(flow)) {
                return;
            }
            Optional<DecisionResolution> resolution = this.getResolution(Direction.INCOMING, pattern, Instant.now());
            for (HeldFrame frame : flow.frames()) {
                this.heldIncomingFrameCount.decrementAndGet();
                try {
                    frame.deliverer().accept(this.constructDelivery(frame.message(), resolution));
                } catch (RuntimeException exception) {
                    System.err.printf("[AC] Release of a held data frame failed: %s\n", exception);
                }
            }
        }
    }

    /**
     * Drops the held data frames of the flows whose session initialization did not arrive in time.
     *
     * @param now the current point in time
     */
    private void dropStaleIncomingFrames(Instant now) {
        Instant oldest = now.minus(INCOMING_HOLD_TIMEOUT);
        for (AccessRequestPattern pattern : List.copyOf(this.heldIncomingFlows.keySet())) {
            HeldFlow flow = this.heldIncomingFlows.get(pattern);
            if (Objects.nonNull(flow) && flow.since().isBefore(oldest) && this.heldIncomingFlows.remove(pattern, flow)) {
                for (HeldFrame frame : flow.frames()) {
                    this.heldIncomingFrameCount.decrementAndGet();
                    frame.deliverer().accept(Optional.empty());
                }
            }
        }
    }

    private Optional<Packet> constructDelivery(PayloadExchangeMessage message,
                                               Optional<DecisionResolution> resolution) {
        // An incoming data frame is accepted only if the resolved decision grants it and permits this PEP to receive it
        if (resolution.filter(DecisionResolution::isGranting)
                .filter(granting -> granting.isNextHop(this.authorizationScope)).isPresent()) {
            return Optional.of(message.getPayload());
        }
        return Optional.empty();
    }

    /**
     * Authorizes an incoming data frame by resolving the access decisions that a session initialization delivered for
     * its flow. An incoming data frame is accepted only if the resolved decision grants it and permits this PEP to
     * receive it.
     *
     * @param message the payload exchange message carrying the incoming data frame
     * @return the data frame to be delivered, or an empty optional if it has to be dropped.
     */
    public Optional<Packet> authorizeIncoming(PayloadExchangeMessage message) {
        // Reject empty payload exchange message
        if (!message.hasPayload()) {
            return Optional.empty();
        }

        AccessRequestPattern pattern = PatternFactory.derivePatternFrom(message.getPayload());
        Optional<DecisionResolution> optionalResolution = this.getResolution(Direction.INCOMING, pattern,
                Instant.now());
        if (optionalResolution.filter(DecisionResolution::isGranting)
                .filter(resolution -> resolution.isNextHop(this.authorizationScope)).isPresent()) {
            return Optional.of(message.getPayload());
        }
        return Optional.empty();
    }

    public void processMessage(AccessDecisionMessage message) {
        // Reject empty messages and messages which do not come from a policy decision point (authorization authority)
        if (!this.authenticationClient.verifyMessage(message) || !message.hasPayload()
                || !this.authorizationAuthority.equals(message.getSource())) {
            return;
        }

        List<AccessDecision> decisions = message.getPayload();

        // A session initialization contains the access decisions of all policies matching the access request, all of
        // which are installed before the data frames awaiting the session initialization are released: the
        // enforcement of such a frame resolves the conflicts between all decisions of the session initialization, so
        // that a frame released beforehand would be enforced using an incomplete set of decisions.
        List<AccessDecision> validDecisions = decisions.stream().filter(AccessDecision::isValid).toList();
        if (!validDecisions.isEmpty()) {
            this.installDecisions(message.getRequestPattern(), validDecisions);
        }

        // The session initialization releases the frames awaiting it, whether or not its decisions became effective:
        // a released frame resolves the decisions available afterwards and is dropped if none governs it. It answers
        // the access request of one flow only, as a decision of a general flow pattern does not state the decisions
        // of the policies that match another flow more specifically.
        this.releaseRequest(message.getRequestPattern(), decisions.get(0));
        this.retainRenewedFlow(message.getRequestPattern());
        this.releaseIncomingFrames(message.getRequestPattern());

        System.out.printf("[AC] Session initialization of %d decisions processed: %d incoming, %d outgoing"
                + " flows cached.\n", decisions.size(), this.incomingDecisions.size(), this.outgoingDecisions.size());
    }

    public void processMessage(AccessVerificationMessage message) {
        // Reject empty messages and messages which do not come from a configured verification authority
        if (!this.authenticationClient.verifyMessage(message) || !message.hasPayload()
                || !this.isVerificationAuthority(message.getSource())) {
            return;
        }
        this.resolveVerifications(message.getSource(), message.getRequestPattern(), message.getPayload());
    }

    /**
     * Installs the access decisions of a session initialization in the decision caches of its flow. Each decision is
     * written into the cache of the direction it governs, which requires the green light of the PDP that verifies
     * that direction: a verifying PDP vouches for the decisions written into the cache of its own direction, so that
     * a decision governing both directions requires the green light of both verifying PDPs. A direction for which no
     * verifying PDP is configured is written without verification. The decisions are written into the caches of the
     * flow the session initialization answers only, as a compromised PDP could otherwise have a set of decisions
     * confirmed for another flow, for which it is complete, and have it enforced for this one.
     *
     * @param requestPattern the access request pattern that the session initialization answers
     * @param decisions      the valid access decisions of the session initialization
     */
    private void installDecisions(AccessRequestPattern requestPattern, List<AccessDecision> decisions) {
        // All decisions of the session initialization are submitted to each verifying PDP, which confirms them only if
        // they include each of its own decisions for the flow. One round trip per PDP suffices for a whole session
        // initialization.
        Map<InetAddress, Map<AccessDecision, AccessDecisionVerdict>> verdicts = new HashMap<>();
        for (InetAddress authority : this.getVerificationAuthorities(decisions)) {
            verdicts.put(authority, this.getVerdicts(authority, requestPattern, decisions));
        }

        boolean isLimited = false;
        for (AccessDecision decision : decisions) {
            for (Direction direction : this.getDirections(decision)) {
                InetAddress authority = this.getVerificationAuthority(direction);
                if (Objects.isNull(authority)) {
                    // The server-aided verification is disabled for this direction
                    this.addDecision(direction, requestPattern, decision);
                    continue;
                }

                AccessDecisionVerdict verdict = verdicts.getOrDefault(authority, Map.of()).get(decision);
                if (Objects.nonNull(verdict) && verdict.isVerified()) {
                    // The verifying PDP vouches for the decision until the verdict expires, whatever validity the
                    // issuing PDP states, so that a compromised PDP cannot extend a confirmed decision.
                    this.addDecision(direction, requestPattern, decision.constructLimitedTo(verdict.getValidUntil()));
                    isLimited |= decision.getValidUntil().isAfter(verdict.getValidUntil());
                    continue;
                }

                // The session initialization is discarded without informing the issuing PDP. The outcome is retained
                // for the period of validity of the verdict, so that it is disclosed neither by a repeated access
                // request nor by a repeated verification request.
                System.out.printf("[AC] Unverifiable access decision discarded: %s does not confirm a %s decision.\n",
                        authority.getHostAddress(), decision.getAction());
                if (direction == Direction.OUTGOING) {
                    this.suppressRequests(requestPattern, Objects.isNull(verdict)
                            ? Instant.now().plus(UNREACHABLE_AUTHORITY_BACKOFF) : verdict.getValidUntil());
                }
            }
        }
        if (isLimited) {
            this.limitedSessions.put(requestPattern, decisions);
        } else {
            this.limitedSessions.remove(requestPattern);
        }
    }

    private void addDecision(Direction direction, AccessRequestPattern requestPattern, AccessDecision decision) {
        // Atomic per flow, so that the removal of an expired cache cannot discard the decision being added
        this.getFlowDecisions(direction).compute(requestPattern, (key, cache) -> {
            DecisionCache flowCache = Objects.isNull(cache) ? new DecisionCache() : cache;
            flowCache.addDecision(decision);
            return flowCache;
        });
    }

    private Optional<DecisionResolution> getResolution(Direction direction, AccessRequestPattern pattern,
                                                       Instant instant) {
        DecisionCache cache = this.getFlowDecisions(direction).get(pattern);
        return Objects.isNull(cache) ? Optional.empty() : cache.getResolution(pattern, instant);
    }

    /**
     * Gets the verifying PDPs that have to vouch for at least one access decision of a session initialization, i.e.
     * those verifying a direction whose decision cache one of the decisions is written into.
     *
     * @param decisions the valid access decisions of a session initialization
     * @return the addresses of the verifying PDPs.
     */
    private Set<InetAddress> getVerificationAuthorities(List<AccessDecision> decisions) {
        Set<InetAddress> authorities = new LinkedHashSet<>();
        for (AccessDecision decision : decisions) {
            for (Direction direction : this.getDirections(decision)) {
                InetAddress authority = this.getVerificationAuthority(direction);
                if (Objects.nonNull(authority)) {
                    authorities.add(authority);
                }
            }
        }
        return authorities;
    }

    /**
     * Gets the verdicts of a verifying PDP for the access decisions of a session initialization. The verdicts of a
     * previous verification of the same flow are reused rather than requested again if they concern the same
     * authorizations and still hold, so that the verification of a renewed session initialization costs no round
     * trip. They are not reused for another set of authorizations, as the verifying PDP confirms a set only if it is
     * complete.
     *
     * @param authority      the address of the verifying PDP
     * @param requestPattern the access request pattern that the session initialization answers
     * @param decisions      the valid access decisions of the session initialization
     * @return the verdict per access decision, which contains no verdict for a decision the PDP did not answer for.
     */
    private Map<AccessDecision, AccessDecisionVerdict> getVerdicts(InetAddress authority,
                                                                   AccessRequestPattern requestPattern,
                                                                   List<AccessDecision> decisions) {
        RetainedVerification retainedVerification = new RetainedVerification(authority, requestPattern);
        Map<AccessDecision.Authorization, AccessDecisionVerdict> retained = this.retainedVerdicts
                .get(retainedVerification);
        if (Objects.nonNull(retained) && this.isVerificationReusable(retained, decisions)) {
            Map<AccessDecision, AccessDecisionVerdict> verdicts = new HashMap<>();
            decisions.forEach(decision -> verdicts.put(decision, retained.get(decision.getAuthorization())));
            return verdicts;
        }

        // Request the verdicts of the verifying PDP for all decisions of the session initialization
        PendingVerification pendingVerification = new PendingVerification(authority, requestPattern,
                List.copyOf(decisions));
        RequestableAccessVerification requestableVerification = this.requestedVerifications
                .computeIfAbsent(pendingVerification, key -> new RequestableAccessVerification(this.messageEgress,
                        this.authenticationClient.getSigner(), key.authority(), key.requestPattern(),
                        key.decisions()));

        // Wait until the verifying PDP responded
        List<AccessDecisionVerdict> response;
        try {
            response = requestableVerification.get();
        } catch (RequestTimeoutException exception) {
            System.out.printf("[AC] Unverified session initialization discarded: %s unreachable.\n",
                    authority.getHostAddress());
            return Map.of();
        } finally {
            this.requestedVerifications.remove(pendingVerification, requestableVerification);
        }

        // Retain the verdicts of the verification, so that a renewed session initialization needs no further round trip
        Map<AccessDecision, AccessDecisionVerdict> verdicts = new HashMap<>();
        Map<AccessDecision.Authorization, AccessDecisionVerdict> retainedVerdicts = new HashMap<>();
        for (AccessDecisionVerdict verdict : response) {
            if (decisions.contains(verdict.getDecision())) {
                verdicts.put(verdict.getDecision(), verdict);
                retainedVerdicts.put(verdict.getDecision().getAuthorization(), verdict);
            }
        }
        this.retainedVerdicts.put(retainedVerification, Map.copyOf(retainedVerdicts));
        return verdicts;
    }

    /**
     * Checks whether the retained verdicts of a flow apply to the access decisions of a session initialization, i.e.
     * whether they concern the same authorizations and each of them applies to its decision.
     *
     * @param verdicts  the retained verdicts of the flow, by authorization
     * @param decisions the valid access decisions of the session initialization
     * @return {@code true} if the verdicts apply, {@code false} if they have to be requested again.
     */
    private boolean isVerificationReusable(Map<AccessDecision.Authorization, AccessDecisionVerdict> verdicts,
                                           List<AccessDecision> decisions) {
        Set<AccessDecision.Authorization> authorizations = decisions.stream().map(AccessDecision::getAuthorization)
                .collect(Collectors.toSet());
        return verdicts.keySet().equals(authorizations) && decisions.stream().allMatch(decision -> {
            AccessDecisionVerdict verdict = verdicts.get(decision.getAuthorization());
            return verdict.isValid() && this.isVerdictReusable(verdict, decision);
        });
    }

    /**
     * Checks whether a retained verdict applies to an access decision. A negative verdict applies for its whole period
     * of validity, so that the outcome of the verification is not disclosed by a repeated verification request. A
     * positive verdict applies if it covers the period of validity of the decision. A verdict that was issued for the
     * decision itself but expires earlier applies until it is about to expire, so that a decision received repeatedly
     * is verified once. Otherwise, the decision would be limited to the verdict and expire with it, until the next
     * session initialization arrives, which is why the verdict is requested again.
     *
     * @param verdict  the retained verdict, which is valid
     * @param decision the access decision of a session initialization
     * @return {@code true} if the verdict applies, {@code false} if it has to be requested again.
     */
    private boolean isVerdictReusable(AccessDecisionVerdict verdict, AccessDecision decision) {
        if (!verdict.isVerified() || !decision.getValidUntil().isAfter(verdict.getValidUntil())) {
            return true;
        }
        return verdict.getDecision().equals(decision)
                && Instant.now().plus(RENEWAL_MARGIN).isBefore(verdict.getValidUntil());
    }

    /**
     * Checks whether a data frame has to await an access request. An access request is performed once per data frame
     * flow rather than once per data frame, i.e. for the first data frame of a flow. Afterwards, the access decisions
     * of the flow are renewed before they expire, so that a data frame awaits an access request only if a renewal did
     * not succeed in time.
     * <p>
     * The access request of a flow is performed even if a more general access decision of another flow matches the
     * data frame, as the decisions of a flow are held in caches of their own: such a decision does not state the
     * decisions of the policies that match this flow more specifically.
     *
     * @param pattern    the access request pattern of the data frame
     * @param flow       the state of the flow of the data frame, or {@code null} if it was not requested yet
     * @param resolution the resolution of the access decisions currently available for the data frame
     * @param now        the current point in time
     * @return {@code true} if the data frame has to await an access request, {@code false} otherwise.
     */
    private boolean isRequestRequired(AccessRequestPattern pattern, RequestedFlow flow,
                                      Optional<DecisionResolution> resolution, Instant now) {
        if (resolution.isPresent()) {
            // The decisions are current if they were received for this flow and have not expired since, whether or
            // not another decision of the flow was rejected: the suppression below concerns the flows for which this
            // PEP enforces nothing.
            return Objects.isNull(flow) || !now.isBefore(flow.validUntil);
        }
        // An access decision that a verifying PDP did not confirm is not requested again before its verdict expires,
        // so that the outcome of the verification is not disclosed by repeated access requests.
        return !this.isRequestSuppressed(pattern);
    }

    /**
     * Parks a data frame until the session initialization of its flow arrives. The number of parked flows and data
     * frames is bounded, so that a PEP enforcing a flow per data frame pattern can neither exhaust its memory nor
     * flood a PDP with access requests. A data frame exceeding the bound is dropped.
     *
     * @param pattern the access request pattern of the data frame
     * @param frame   the data frame to be parked
     */
    private void parkFrame(AccessRequestPattern pattern, ParkedFrame frame) {
        if (this.parkedFrameCount.get() >= MAX_PARKED_FRAMES) {
            frame.forwarder().accept(List.of());
            return;
        }

        AtomicBoolean isFirstFrame = new AtomicBoolean();
        Queue<ParkedFrame> frames = this.parkedFlows.compute(pattern, (key, parkedFrames) -> {
            if (Objects.isNull(parkedFrames)) {
                if (this.parkedFlows.size() >= MAX_PARKED_FLOWS) {
                    return null;
                }
                parkedFrames = new ArrayDeque<>();
                isFirstFrame.set(true);
            }
            parkedFrames.add(frame);
            this.parkedFrameCount.incrementAndGet();
            return parkedFrames;
        });
        if (Objects.isNull(frames)) {
            frame.forwarder().accept(List.of());
        } else if (isFirstFrame.get()) {
            this.parkedFlowExecutor.execute(() -> this.releaseParkedFrames(pattern));
        }
    }

    /**
     * Requests the access decisions of a parked flow and enforces the parked data frames afterwards, in the order of
     * their arrival. The data frames of the flow are dropped if no session initialization arrives.
     *
     * @param pattern the access request pattern of the parked flow
     */
    private void releaseParkedFrames(AccessRequestPattern pattern) {
        RequestableAccessDecision requestableDecision = this.requestedDecisions.computeIfAbsent(pattern,
                key -> new RequestableAccessDecision(this.messageEgress, this.authenticationClient.getSigner(),
                        authorizationAuthority, pattern));

        // Wait until the session initialization was processed
        boolean isAnswered = true;
        try {
            requestableDecision.get();
            this.retainRequestedFlow(pattern, this.getResolution(Direction.OUTGOING, pattern, Instant.now()));
        } catch (RequestTimeoutException | IllegalStateException exception) {
            isAnswered = false;
            this.requestedDecisions.remove(pattern, requestableDecision);
        }

        // Resolve per data frame, as a session initialization may contain multiple conflicting access decisions. A
        // failing data frame must not affect the subsequent ones, as the flow would otherwise remain parked for good.
        for (ParkedFrame frame = this.pollParkedFrame(pattern); Objects.nonNull(frame);
             frame = this.pollParkedFrame(pattern)) {
            try {
                frame.forwarder().accept(isAnswered ? constructMessages(frame.packet(),
                        this.getResolution(Direction.OUTGOING, pattern, Instant.now())) : List.of());
            } catch (RuntimeException exception) {
                System.err.printf("[AC] Release of a parked data frame failed: %s\n", exception);
            }
        }
    }

    /**
     * Removes the next parked data frame of a flow. The flow is no longer parked as soon as none remains, which is
     * decided atomically, so that a subsequent data frame either is parked and released here or finds no parked frame.
     *
     * @param pattern the access request pattern of the parked flow
     * @return the next parked data frame, or {@code null} if none remains.
     */
    private ParkedFrame pollParkedFrame(AccessRequestPattern pattern) {
        AtomicReference<ParkedFrame> frame = new AtomicReference<>();
        this.parkedFlows.computeIfPresent(pattern, (key, frames) -> {
            frame.set(frames.poll());
            return Objects.isNull(frame.get()) ? null : frames;
        });
        if (Objects.nonNull(frame.get())) {
            this.parkedFrameCount.decrementAndGet();
        }
        return frame.get();
    }

    private static List<PayloadExchangeMessage> constructMessages(Packet packet,
                                                                  Optional<DecisionResolution> resolution) {
        // A granted data frame is forwarded to each next hop, a denied one is dropped
        return resolution.filter(DecisionResolution::isGranting)
                .map(granting -> granting.nextHops().stream()
                        .map(nextHop -> new PayloadExchangeMessage(nextHop, null, packet))
                        .toList())
                .orElseGet(List::of);
    }

    /**
     * Retains that an access request was performed for a flow, so that its access decisions are renewed before they
     * expire rather than once per data frame. The number of retained flows is bounded, so that a PEP enforcing a flow
     * per data frame pattern cannot exhaust its memory.
     *
     * @param pattern    the access request pattern the access request was performed for
     * @param resolution the resolution of the access decisions received for the flow
     */
    private void retainRequestedFlow(AccessRequestPattern pattern, Optional<DecisionResolution> resolution) {
        if (resolution.isEmpty()) {
            // Nothing was received for the flow, so that the next data frame requests again unless it is suppressed
            return;
        }
        if (this.requestedFlows.size() >= MAX_REQUESTED_FLOWS) {
            this.removeLeastRecentFlow();
        }
        this.requestedFlows.put(pattern, new RequestedFlow(resolution.get().validUntil(), Instant.now()));
    }

    /**
     * Removes the flow whose last data frame is the oldest, so that a PEP reaching the bound of retained flows continues
     * to renew the flows it actually enforces.
     */
    private void removeLeastRecentFlow() {
        this.requestedFlows.entrySet().stream()
                .min(Comparator.comparing(entry -> entry.getValue().lastFrame))
                .ifPresent(entry -> this.requestedFlows.remove(entry.getKey(), entry.getValue()));
    }

    /**
     * Retains the outcome of a renewal answered by a session initialization, so that the flow is renewed again before
     * the decisions it received expire.
     *
     * @param pattern the access request pattern of the answered access request
     */
    private void retainRenewedFlow(AccessRequestPattern pattern) {
        RequestedFlow flow = this.requestedFlows.get(pattern);
        if (Objects.nonNull(flow)) {
            this.getResolution(Direction.OUTGOING, pattern, Instant.now())
                    .ifPresent(resolution -> flow.validUntil = resolution.validUntil());
        }
    }

    /**
     * Suppresses the access requests of a flow until the given point in time, after which its session initialization
     * is requested and verified anew.
     *
     * @param pattern    the access request pattern of the flow whose session initialization was not confirmed
     * @param validUntil the point in time until the access requests are suppressed
     */
    private void suppressRequests(AccessRequestPattern pattern, Instant validUntil) {
        this.suppressedRequests.merge(pattern, validUntil,
                (current, update) -> current.isAfter(update) ? current : update);
        this.suppressedRequests.values().removeIf(instant -> instant.isBefore(Instant.now()));
    }

    /**
     * Checks whether the access requests of the flow of a data frame are suppressed, i.e. whether this PEP holds an
     * unexpired negative verdict for the session initialization of that flow.
     *
     * @param pattern the access request pattern of the data frame
     * @return {@code true} if no access request is to be performed, {@code false} otherwise.
     */
    private boolean isRequestSuppressed(AccessRequestPattern pattern) {
        Instant validUntil = this.suppressedRequests.get(pattern);
        return Objects.nonNull(validUntil) && Instant.now().isBefore(validUntil);
    }

    /**
     * Gets the directions whose decision cache an access decision is written into. A granting decision governs the
     * incoming data frames of this PEP if this PEP is one of its next hops, and the outgoing ones otherwise. A
     * decision that neither grants nor applies has an empty next hop set and may exclude a subset of a flow that is
     * granted in either direction, which is why it governs both directions.
     *
     * @param decision the access decision of a session initialization
     * @return the directions the access decision governs.
     */
    private Set<Direction> getDirections(AccessDecision decision) {
        if (!decision.isGranting()) {
            return EnumSet.allOf(Direction.class);
        }
        return decision.isNextHop(this.authorizationScope)
                ? EnumSet.of(Direction.INCOMING) : EnumSet.of(Direction.OUTGOING);
    }

    /**
     * Gets the address of the PDP that verifies the access decisions written into the decision cache of a direction.
     *
     * @param direction the direction in question
     * @return the address of the verifying PDP, or {@code null} if the verification is disabled for the direction.
     */
    private InetAddress getVerificationAuthority(Direction direction) {
        return direction == Direction.INCOMING
                ? this.incomingVerificationAuthority : this.outgoingVerificationAuthority;
    }

    /**
     * Gets the decision caches of a direction, one per flow.
     *
     * @param direction the direction in question
     * @return the decision caches of the given direction, by access request pattern of their flow.
     */
    private ConcurrentMap<AccessRequestPattern, DecisionCache> getFlowDecisions(Direction direction) {
        return direction == Direction.INCOMING ? this.incomingDecisions : this.outgoingDecisions;
    }

    private boolean isVerificationAuthority(InetAddress address) {
        return Objects.nonNull(address) && (address.equals(this.incomingVerificationAuthority)
                || address.equals(this.outgoingVerificationAuthority));
    }

    private void releaseRequest(AccessRequestPattern pattern, AccessDecision decision) {
        RequestableAccessDecision requestableDecision = this.requestedDecisions.get(pattern);
        if (Objects.nonNull(requestableDecision)) {
            requestableDecision.set(decision);
            // A request issued concurrently for the same flow pattern is left in place, as its requester awaits a
            // session initialization that is yet to arrive.
            this.requestedDecisions.remove(pattern, requestableDecision);
        }
    }

    private void resolveVerifications(InetAddress authority, AccessRequestPattern requestPattern,
                                      List<AccessDecisionVerdict> verdicts) {
        Set<AccessDecision> verifiedDecisions = verdicts.stream().map(AccessDecisionVerdict::getDecision)
                .collect(Collectors.toUnmodifiableSet());
        requestedVerifications.entrySet().stream().parallel()
                .filter(entry -> entry.getValue().isUnavailable()
                        && entry.getKey().authority().equals(authority)
                        && entry.getKey().requestPattern().equals(requestPattern)
                        && verifiedDecisions.containsAll(entry.getKey().decisions()))
                .forEach(entry -> entry.getValue().set(verdicts));
    }

    /**
     * Represents a data frame that awaits the session initialization of its flow.
     *
     * @param packet    the data frame
     * @param forwarder receives the payload exchange messages to be sent once the data frame is enforced
     */
    private record ParkedFrame(Packet packet, Consumer<List<PayloadExchangeMessage>> forwarder) {
    }

    /**
     * Represents an incoming data frame that awaits the session initialization of its flow.
     *
     * @param message   the payload exchange message carrying the data frame
     * @param deliverer receives the data frame to be delivered, or an empty optional if it has to be dropped
     */
    private record HeldFrame(PayloadExchangeMessage message, Consumer<Optional<Packet>> deliverer) {
    }

    /**
     * Represents the held incoming data frames of a flow and the point in time the first of them was held.
     *
     * @param since  the point in time the first data frame of the flow was held
     * @param frames the held data frames, in the order of their arrival
     */
    private record HeldFlow(Instant since, Queue<HeldFrame> frames) {
    }

    /**
     * Represents the state of a flow whose access decisions were requested and are kept current by this PEP.
     */
    private static final class RequestedFlow {
        private volatile Instant validUntil;
        private volatile Instant lastFrame;
        private volatile Instant lastRenewal;

        private RequestedFlow(Instant validUntil, Instant lastFrame) {
            this.validUntil = validUntil;
            this.lastFrame = lastFrame;
        }
    }

    /**
     * Identifies the direction of the data frames that an access decision governs, and thereby the decision cache
     * the decision is written into and the PDP that verifies it.
     */
    private enum Direction {
        /**
         * The data frames this PEP receives from another PEP.
         */
        INCOMING,
        /**
         * The data frames this PEP receives from the SAS device it protects.
         */
        OUTGOING
    }

    /**
     * Identifies a pending access decision verification by the verifying PDP that it was requested from, the flow,
     * and the access decisions that it concerns. The response of one verifying PDP therefore cannot satisfy a
     * verification requested from another one, and the verdicts for one flow cannot satisfy the verification of
     * another flow.
     *
     * @param authority      the address of the verifying PDP the verification was requested from
     * @param requestPattern the access request pattern of the flow
     * @param decisions      the access decisions to be verified
     */
    private record PendingVerification(InetAddress authority, AccessRequestPattern requestPattern,
                                       List<AccessDecision> decisions) {
    }

    /**
     * Identifies the retained verdicts of a verification by the verifying PDP that issued them and by the flow they
     * concern. The verdicts of one verifying PDP are therefore not reused for the direction that another one
     * verifies, nor for another flow, whereas the renewed session initialization of a flow reuses the verdicts of its
     * predecessor if it states the same authorizations.
     *
     * @param authority      the address of the verifying PDP that issued the verdicts
     * @param requestPattern the access request pattern of the flow
     */
    private record RetainedVerification(InetAddress authority, AccessRequestPattern requestPattern) {
    }
}
