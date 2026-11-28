package com.gstuer.casc.pdp;

import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.PolicyExchangeAcknowledgementMessage;
import com.gstuer.casc.common.message.PolicyExchangeMessage;
import com.gstuer.casc.common.message.PolicyExchangeRequestMessage;
import com.gstuer.casc.common.policy.PolicyDefinition;
import com.gstuer.casc.common.policy.PolicyExchange;
import com.gstuer.casc.common.policy.PolicyExchangeAcknowledgement;

import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;

/**
 * Obtains the access control policies of a policy decision point (PDP) from its policy administration and storage point
 * (PASP). A PDP requests a complete policy exchange when it starts and repeats the request until it is answered, so that
 * a PDP and a PASP can be started in any order. The request is not repeated while parts of an exchange arrive, as a
 * PASP restarts a complete exchange on each request, which a large policy set would otherwise never complete.
 * Afterwards, a PASP distributes the changes via incremental policy
 * exchanges. A policy exchange takes effect as a whole once all of its parts are received, and every part is
 * acknowledged, as a PASP repeats it otherwise.
 */
public class PolicySubscriber {
    private static final Duration REQUEST_PERIOD = Duration.ofSeconds(1);

    private final InetAddress policyAuthority;
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> messageEgress;
    private final EvaluationManager evaluationManager;
    private final Map<String, PolicyDefinition> policies;
    private final Map<Integer, PolicyExchange> receivedParts;
    private long currentExchange;
    private long appliedExchange;
    private volatile boolean isSynchronized;
    private volatile long lastPartNanos;
    private volatile boolean hasReceivedPart;

    /**
     * Constructs a new {@link PolicySubscriber}.
     *
     * @param policyAuthority      the address of the PASP of this PDP
     * @param authenticationClient the client used to sign and verify messages
     * @param messageEgress        the queue of outbound messages
     * @param evaluationManager    the evaluation manager that evaluates the obtained policies
     */
    public PolicySubscriber(InetAddress policyAuthority, AuthenticationClient authenticationClient,
                            BlockingQueue<AccessControlMessage<?>> messageEgress, EvaluationManager evaluationManager) {
        this.policyAuthority = Objects.requireNonNull(policyAuthority);
        this.authenticationClient = Objects.requireNonNull(authenticationClient);
        this.messageEgress = Objects.requireNonNull(messageEgress);
        this.evaluationManager = Objects.requireNonNull(evaluationManager);
        this.policies = new HashMap<>();
        this.receivedParts = new TreeMap<>();
    }

    /**
     * Requests a complete policy exchange, repeatedly until the PASP answered it.
     */
    public void requestPolicies() {
        Thread thread = new Thread(() -> {
            while (!this.isSynchronized) {
                // A stalled exchange is requested anew, e.g. after the PASP restarted during the exchange
                boolean isExchangeInProgress = this.hasReceivedPart
                        && System.nanoTime() - this.lastPartNanos < 2 * REQUEST_PERIOD.toNanos();
                if (!isExchangeInProgress) {
                    this.authenticationClient.signMessage(new PolicyExchangeRequestMessage(this.policyAuthority, null,
                            System.currentTimeMillis())).ifPresent(this.messageEgress::offer);
                }
                try {
                    Thread.sleep(REQUEST_PERIOD.toMillis());
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        thread.setDaemon(true);
        thread.start();
    }

    /**
     * Processes a part of a policy exchange whose signature was verified.
     *
     * @param message the received part of a policy exchange
     */
    public synchronized void processVerifiedMessage(PolicyExchangeMessage message) {
        if (!this.policyAuthority.equals(message.getSource())) {
            System.out.printf("[PDP] Policy exchange of %s discarded: not the PASP of this PDP.\n",
                    message.getSource().getHostAddress());
            return;
        }

        PolicyExchange part = message.getPayload();
        this.lastPartNanos = System.nanoTime();
        this.hasReceivedPart = true;
        this.acknowledge(part);
        if (part.exchange() <= this.appliedExchange || part.exchange() < this.currentExchange) {
            // A repeated part or a part of a superseded policy exchange has no further effect
            return;
        }
        if (part.exchange() > this.currentExchange) {
            this.currentExchange = part.exchange();
            this.receivedParts.clear();
        }
        this.receivedParts.put(part.part(), part);
        if (this.receivedParts.size() == part.parts()) {
            this.applyPolicyExchange(List.copyOf(this.receivedParts.values()));
            this.appliedExchange = part.exchange();
            this.receivedParts.clear();
        }
    }

    private void acknowledge(PolicyExchange part) {
        PolicyExchangeAcknowledgement acknowledgement = new PolicyExchangeAcknowledgement(part.exchange(), part.part());
        this.authenticationClient.signMessage(new PolicyExchangeAcknowledgementMessage(this.policyAuthority, null,
                acknowledgement)).ifPresent(this.messageEgress::offer);
    }

    private void applyPolicyExchange(List<PolicyExchange> parts) {
        boolean isComplete = parts.get(0).complete();
        List<PolicyDefinition> receivedPolicies = new ArrayList<>();
        Set<String> removedPolicies = new HashSet<>();
        for (PolicyExchange part : parts) {
            receivedPolicies.addAll(part.policies());
            removedPolicies.addAll(part.removedPolicies());
        }
        if (isComplete) {
            // A complete policy exchange states all policies of this PDP, so that all others have been removed
            removedPolicies.addAll(this.policies.keySet());
            receivedPolicies.forEach(policy -> removedPolicies.remove(policy.id()));
            this.isSynchronized = true;
        }

        int changedPolicies = 0;
        for (PolicyDefinition policy : receivedPolicies) {
            // A policy that did not change keeps its evaluator, so that its current access decision stays in effect
            if (!policy.equals(this.policies.get(policy.id()))) {
                try {
                    this.evaluationManager.setPolicy(policy.id(), policy.constructPolicy());
                    this.policies.put(policy.id(), policy);
                    changedPolicies++;
                } catch (IllegalArgumentException exception) {
                    System.err.printf("[PDP] Policy discarded: %s\n", exception.getMessage());
                }
            }
        }
        for (String identifier : removedPolicies) {
            this.evaluationManager.removePolicy(identifier);
            this.policies.remove(identifier);
        }
        System.out.printf("[PDP] %s policy exchange applied: %d created or modified, %d removed, %d policies in total.\n",
                isComplete ? "Complete" : "Incremental", changedPolicies, removedPolicies.size(), this.policies.size());
    }
}
