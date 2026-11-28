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
import java.util.ArrayList;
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
    private static final int MAX_REQUESTED_FLOWS = 1024;
    private static final int MAX_PARKED_FLOWS = 64;
    private static final int MAX_PARKED_FRAMES = 8192;
    private static final long RENEWAL_CHECK_PERIOD_MILLISECONDS = 50;

    // Shorter than the time a PDP renews its access decisions before they expire, and allows for one repeated request.
    private final TemporalAmount RENEWAL_MARGIN = Duration.ofMillis(200);
    private final TemporalAmount RENEWAL_RETRY_PERIOD = Duration.ofMillis(100);
    // Exceeds the pause of a flow that is silent in normal operation, e.g. the heartbeat of a GOOSE publisher.
    private final TemporalAmount IDLE_FLOW_TIMEOUT = Duration.ofMinutes(5);
    private final TemporalAmount UNREACHABLE_AUTHORITY_BACKOFF = Duration.ofSeconds(1);

    private final InetAddress authorizationAuthority;
    private final InetAddress authorizationScope;
    private final InetAddress incomingVerificationAuthority;
    private final InetAddress outgoingVerificationAuthority;
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> messageEgress;
    private final ConcurrentMap<AccessRequestPattern, RequestableAccessDecision> requestedDecisions;
    private final ConcurrentMap<PendingVerification, RequestableAccessVerification> requestedVerifications;
    private final ConcurrentMap<RetainedVerdict, AccessDecisionVerdict> retainedVerdicts;
    private final ConcurrentMap<AccessRequestPattern, Instant> suppressedRequests;
    private final ConcurrentMap<AccessRequestPattern, RequestedFlow> requestedFlows;
    private final ConcurrentMap<AccessRequestPattern, Queue<ParkedFrame>> parkedFlows;
    private final ConcurrentMap<AccessDecision.Authorization, AccessDecision> limitedDecisions;
    private final Set<AccessDecision.Authorization> renewedVerdicts;
    private final AtomicInteger parkedFrameCount;
    private final ExecutorService parkedFlowExecutor;
    private final ScheduledExecutorService renewalExecutor;
    private final DecisionCache outgoingDecisions;
    private final DecisionCache incomingDecisions;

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
        this.limitedDecisions = new ConcurrentHashMap<>();
        this.renewedVerdicts = ConcurrentHashMap.newKeySet();
        this.parkedFrameCount = new AtomicInteger();
        this.outgoingDecisions = new DecisionCache();
        this.incomingDecisions = new DecisionCache();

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
     * Authorizes an outgoing data frame by resolving the access decisions available for outgoing data frames. An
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
        Optional<DecisionResolution> optionalResolution = this.outgoingDecisions.getResolution(pattern, now);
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
        Instant oldestFrame = now.minus(IDLE_FLOW_TIMEOUT);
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
     * Requests the verdicts anew that limit an access decision and are about to expire, so that the decision outlives
     * the verdict if the verifying PDP still vouches for it. A PEP does so independently of the session initializations
     * it receives, as a next hop receives them only when the requesting PEP renews the decision.
     *
     * @param now the current point in time
     */
    void renewVerdicts(Instant now) {
        Instant deadline = now.plus(RENEWAL_MARGIN);
        this.limitedDecisions.values().removeIf(decision -> !deadline.isBefore(decision.getValidUntil()));
        this.limitedDecisions.forEach((authorization, decision) -> {
            boolean isDue = this.getDirections(decision).stream()
                    .map(this::getVerificationAuthority)
                    .filter(Objects::nonNull)
                    .map(authority -> this.retainedVerdicts.get(new RetainedVerdict(authority, authorization)))
                    .filter(Objects::nonNull)
                    .anyMatch(verdict -> !deadline.isBefore(verdict.getValidUntil()));
            if (isDue && this.renewedVerdicts.add(authorization)) {
                this.parkedFlowExecutor.execute(() -> {
                    try {
                        this.installDecisions(List.of(decision));
                    } finally {
                        this.renewedVerdicts.remove(authorization);
                    }
                });
            }
        });
    }

    /**
     * Authorizes an incoming data frame by resolving the access decisions available for incoming data frames. An
     * incoming data frame is accepted only if the resolved decision grants it and permits this PEP to receive it.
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
        Optional<DecisionResolution> optionalResolution = this.incomingDecisions.getResolution(pattern,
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
        this.installDecisions(validDecisions);

        // The session initialization releases the frames awaiting it, whether or not its decisions became effective:
        // a released frame resolves the decisions available afterwards and is dropped if none governs it. It answers
        // the access request of one flow only, as a decision of a general flow pattern does not state the decisions
        // of the policies that match another flow more specifically.
        this.releaseRequest(message.getRequestPattern(), decisions.get(0));
        this.retainRenewedFlow(message.getRequestPattern());

        System.out.printf("[AC] Session initialization of %d decisions processed: %d incoming, %d outgoing"
                        + " decisions cached.\n", decisions.size(), this.incomingDecisions.getDecisionCount(),
                this.outgoingDecisions.getDecisionCount());
    }

    public void processMessage(AccessVerificationMessage message) {
        // Reject empty messages and messages which do not come from a configured verification authority
        if (!this.authenticationClient.verifyMessage(message) || !message.hasPayload()
                || !this.isVerificationAuthority(message.getSource())) {
            return;
        }
        this.resolveVerifications(message.getSource(), message.getPayload());
    }

    /**
     * Installs the access decisions of a session initialization in the local session state. Each decision is written
     * into the decision cache of the direction it governs, which requires the green light of the PDP that verifies
     * that direction: a verifying PDP vouches for the decisions written into the cache of its own direction, so that
     * a decision governing both directions requires the green light of both verifying PDPs. A direction for which no
     * verifying PDP is configured is written without verification.
     *
     * @param decisions the valid access decisions of a session initialization
     */
    private void installDecisions(List<AccessDecision> decisions) {
        // The decisions are verified in one request per verifying PDP, so that one round trip per PDP suffices for a
        // whole session initialization.
        Map<InetAddress, Map<AccessDecision, AccessDecisionVerdict>> verdicts = new HashMap<>();
        this.getDecisionsByAuthority(decisions).forEach((authority, authorityDecisions) ->
                verdicts.put(authority, this.getVerdicts(authority, List.copyOf(authorityDecisions))));

        for (AccessDecision decision : decisions) {
            for (Direction direction : this.getDirections(decision)) {
                InetAddress authority = this.getVerificationAuthority(direction);
                if (Objects.isNull(authority)) {
                    // The server-aided verification is disabled for this direction
                    this.getDecisions(direction).addDecision(decision);
                    continue;
                }

                AccessDecisionVerdict verdict = verdicts.getOrDefault(authority, Map.of()).get(decision);
                if (Objects.nonNull(verdict) && verdict.isVerified()) {
                    // The verifying PDP vouches for the decision until the verdict expires, whatever validity the
                    // issuing PDP states, so that a compromised PDP cannot extend a confirmed decision.
                    this.getDecisions(direction).addDecision(decision.constructLimitedTo(verdict.getValidUntil()));
                    if (decision.getValidUntil().isAfter(verdict.getValidUntil())) {
                        this.limitedDecisions.put(decision.getAuthorization(), decision);
                    }
                    continue;
                }
                this.limitedDecisions.remove(decision.getAuthorization());

                // The session initialization is discarded without informing the issuing PDP. The outcome is retained
                // for the period of validity of the verdict, so that it is disclosed neither by a repeated access
                // request nor by a repeated verification request.
                System.out.printf("[AC] Unverifiable access decision discarded: %s does not confirm a %s decision.\n",
                        authority.getHostAddress(), decision.getAction());
                if (direction == Direction.OUTGOING) {
                    this.suppressRequests(decision.getPattern(), Objects.isNull(verdict)
                            ? Instant.now().plus(UNREACHABLE_AUTHORITY_BACKOFF) : verdict.getValidUntil());
                }
            }
        }
    }

    /**
     * Gets the access decisions of a session initialization that each verifying PDP has to vouch for, i.e. those
     * written into the decision cache of the direction that the PDP verifies.
     *
     * @param decisions the valid access decisions of a session initialization
     * @return the access decisions to be verified, by the address of the verifying PDP.
     */
    private Map<InetAddress, Set<AccessDecision>> getDecisionsByAuthority(List<AccessDecision> decisions) {
        Map<InetAddress, Set<AccessDecision>> decisionsByAuthority = new HashMap<>();
        for (AccessDecision decision : decisions) {
            for (Direction direction : this.getDirections(decision)) {
                InetAddress authority = this.getVerificationAuthority(direction);
                if (Objects.nonNull(authority)) {
                    decisionsByAuthority.computeIfAbsent(authority, key -> new LinkedHashSet<>()).add(decision);
                }
            }
        }
        return decisionsByAuthority;
    }

    /**
     * Gets the verdicts of a verifying PDP for the given access decisions. A verdict that is still valid is retained
     * rather than requested again, so that the verification of a renewed session initialization costs no round trip
     * as long as the verdicts of its decisions hold.
     *
     * @param authority the address of the verifying PDP
     * @param decisions the access decisions to be verified
     * @return the verdict per access decision, which contains no verdict for a decision the PDP did not answer for.
     */
    private Map<AccessDecision, AccessDecisionVerdict> getVerdicts(InetAddress authority,
                                                                   List<AccessDecision> decisions) {
        Map<AccessDecision, AccessDecisionVerdict> verdicts = new HashMap<>();
        List<AccessDecision> unverifiedDecisions = new ArrayList<>();
        for (AccessDecision decision : decisions) {
            AccessDecisionVerdict verdict = this.retainedVerdicts
                    .get(new RetainedVerdict(authority, decision.getAuthorization()));
            if (Objects.nonNull(verdict) && verdict.isValid() && this.isVerdictReusable(verdict, decision)) {
                verdicts.put(decision, verdict);
            } else {
                unverifiedDecisions.add(decision);
            }
        }
        if (unverifiedDecisions.isEmpty()) {
            return verdicts;
        }

        // Request the verdicts of the verifying PDP for the decisions without a retained verdict
        PendingVerification pendingVerification = new PendingVerification(authority, List.copyOf(unverifiedDecisions));
        RequestableAccessVerification requestableVerification = this.requestedVerifications
                .computeIfAbsent(pendingVerification, key -> new RequestableAccessVerification(this.messageEgress,
                        this.authenticationClient.getSigner(), key.authority(), key.decisions()));

        // Wait until the verifying PDP responded
        List<AccessDecisionVerdict> response;
        try {
            response = requestableVerification.get();
        } catch (RequestTimeoutException exception) {
            System.out.printf("[AC] Unverified session initialization discarded: %s unreachable.\n",
                    authority.getHostAddress());
            return verdicts;
        } finally {
            this.requestedVerifications.remove(pendingVerification, requestableVerification);
        }

        // Retain the verdicts of the decisions that were verified, so that they need no further round trip
        for (AccessDecisionVerdict verdict : response) {
            if (!unverifiedDecisions.contains(verdict.getDecision())) {
                continue;
            }
            this.retainedVerdicts.put(new RetainedVerdict(authority,
                    verdict.getDecision().getAuthorization()), verdict);
            verdicts.put(verdict.getDecision(), verdict);
        }
        return verdicts;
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
     * data frame. Such a decision does not state the decisions of the policies that match this flow more
     * specifically, so that enforcing it would enforce a policy set that depends on the flow which happened to be
     * requested first: a denial that excludes this flow from a more generally granted one would never reach this
     * PEP.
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
            this.retainRequestedFlow(pattern, this.outgoingDecisions.getResolution(pattern, Instant.now()));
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
                        this.outgoingDecisions.getResolution(pattern, Instant.now())) : List.of());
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
            this.outgoingDecisions.getResolution(pattern, Instant.now())
                    .ifPresent(resolution -> flow.validUntil = resolution.validUntil());
        }
    }

    /**
     * Suppresses the access requests for the data frames of a flow pattern until the given point in time, after
     * which the unverifiable access decision of that flow is requested and verified anew.
     *
     * @param pattern    the flow pattern of the unverifiable access decision
     * @param validUntil the point in time until the access requests are suppressed
     */
    private void suppressRequests(AccessRequestPattern pattern, Instant validUntil) {
        this.suppressedRequests.merge(pattern, validUntil,
                (current, update) -> current.isAfter(update) ? current : update);
        this.suppressedRequests.values().removeIf(instant -> instant.isBefore(Instant.now()));
    }

    /**
     * Checks whether the access requests for a data frame are suppressed, i.e. whether this PEP holds an unexpired
     * negative verdict for a flow pattern that matches the data frame.
     *
     * @param pattern the access request pattern of the data frame
     * @return {@code true} if no access request is to be performed, {@code false} otherwise.
     */
    private boolean isRequestSuppressed(AccessRequestPattern pattern) {
        Instant instant = Instant.now();
        return this.suppressedRequests.entrySet().stream()
                .anyMatch(entry -> instant.isBefore(entry.getValue()) && pattern.contains(entry.getKey()));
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
     * Gets the decision cache of a direction.
     *
     * @param direction the direction in question
     * @return the access decisions enforced for the data frames of the given direction.
     */
    private DecisionCache getDecisions(Direction direction) {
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

    private void resolveVerifications(InetAddress authority, List<AccessDecisionVerdict> verdicts) {
        Set<AccessDecision> verifiedDecisions = verdicts.stream().map(AccessDecisionVerdict::getDecision)
                .collect(Collectors.toUnmodifiableSet());
        requestedVerifications.entrySet().stream().parallel()
                .filter(entry -> entry.getValue().isUnavailable()
                        && entry.getKey().authority().equals(authority)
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
     * Identifies a pending access decision verification by the verifying PDP that it was requested from and by the
     * access decisions that it concerns. The verifying PDP is part of the identity, so that the response of one
     * verifying PDP cannot satisfy a verification requested from another one, e.g. if the verification of incoming
     * and of outgoing access decisions is delegated to two different PDPs.
     *
     * @param authority the address of the verifying PDP the verification was requested from
     * @param decisions the access decisions to be verified
     */
    private record PendingVerification(InetAddress authority, List<AccessDecision> decisions) {
    }

    /**
     * Identifies a retained {@link AccessDecisionVerdict verdict} by the verifying PDP that issued it and by the
     * {@link AccessDecision.Authorization authorization} it concerns. The verdict of one verifying PDP is therefore
     * not reused for the direction that another one verifies, whereas the renewed access decision of a policy
     * reuses the verdict of its predecessor, as the two state an equal authorization and a verdict is retained only
     * for as long as both PDPs vouch for their decision.
     *
     * @param authority     the address of the verifying PDP that issued the verdict
     * @param authorization the authorization the verdict concerns
     */
    private record RetainedVerdict(InetAddress authority, AccessDecision.Authorization authorization) {
    }
}
