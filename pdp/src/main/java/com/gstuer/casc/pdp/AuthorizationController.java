package com.gstuer.casc.pdp;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessDecisionVerdict;
import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.pdp.attribute.AttributeSubscriber;
import com.gstuer.casc.common.cryptography.Authenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AccessDecisionMessage;
import com.gstuer.casc.common.message.AccessRequestMessage;
import com.gstuer.casc.common.message.AccessVerificationMessage;
import com.gstuer.casc.common.message.AccessVerificationRequestMessage;
import com.gstuer.casc.common.message.AttributeExchangeMessage;
import com.gstuer.casc.common.message.KeyExchangeMessage;
import com.gstuer.casc.common.message.KeyExchangeRequestMessage;
import com.gstuer.casc.common.message.PolicyExchangeMessage;
import com.gstuer.casc.common.pattern.AccessRequestPattern;

import java.net.InetAddress;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

public class AuthorizationController {
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> egressQueue;
    private final AttributeSubscriber attributeSubscriber;
    private final EvaluationManager evaluationManager;
    private final PolicySubscriber policySubscriber;

    /**
     * Constructs a new {@link AuthorizationController}, whose access control policies are obtained from a PASP.
     *
     * @param egressQueue             the queue of outbound access control messages
     * @param authenticationAuthority the address of the authentication authority
     * @param authenticator           the authenticator used to sign and verify messages
     * @param policyAuthority         the address of the PASP of this PDP
     */
    public AuthorizationController(BlockingQueue<AccessControlMessage<?>> egressQueue,
                                   InetAddress authenticationAuthority, Authenticator<?, ?> authenticator,
                                   InetAddress policyAuthority) {
        this.egressQueue = egressQueue;
        this.authenticationClient = new AuthenticationClient(authenticationAuthority, authenticator, this.egressQueue);
        this.attributeSubscriber = new AttributeSubscriber(this.authenticationClient, this.egressQueue);
        this.evaluationManager = new EvaluationManager(attributeSubscriber);
        this.policySubscriber = new PolicySubscriber(policyAuthority, this.authenticationClient, this.egressQueue,
                this.evaluationManager);
    }

    /**
     * Requests the access control policies from the PASP of this PDP.
     */
    public void requestPolicies() {
        this.policySubscriber.requestPolicies();
    }

    public void handleRequest(AccessControlMessage<?> accessControlMessage) {
        long arrivalTime = System.nanoTime();
        // Identify type of message
        if (accessControlMessage instanceof KeyExchangeMessage message) {
            // Forward message to authentication manager for processing
            this.authenticationClient.processMessage(message);
        } else if (accessControlMessage instanceof KeyExchangeRequestMessage message) {
            // Forward message to authentication manager for processing
            this.authenticationClient.processMessage(message);
        } else if (accessControlMessage instanceof AttributeExchangeMessage message) {
            // Verify message signature
            if (!this.authenticationClient.verifyMessage(message)) {
                return;
            }
            // Forward message to attribute subscriber for processing
            this.attributeSubscriber.processVerifiedMessage(message);
        } else if (accessControlMessage instanceof PolicyExchangeMessage message) {
            // Verify message signature
            if (!this.authenticationClient.verifyMessage(message) || !message.hasPayload()) {
                return;
            }
            // Forward message to policy subscriber for processing
            this.policySubscriber.processVerifiedMessage(message);
        } else if (accessControlMessage instanceof AccessRequestMessage message) {
            // Verify signature
            if (!this.authenticationClient.verifyMessage(message)) {
                return;
            }

            // Get all matching decisions for message
            AccessRequestPattern pattern = message.getPayload();
            List<AccessDecision> decisions = this.evaluationManager.getDecisions(pattern);

            // Send the session initialization to the requester first, as it holds the data frames of the flow until the
            // session initialization arrives, whereas a next hop holds a data frame only if it arrives earlier.
            if (!this.offerSessionInitialization(message.getSource(), pattern, decisions)) {
                return;
            }

            // Send the session initialization to each next hop of a granting decision, excluding the requester
            Set<InetAddress> nextHops = decisions.stream().filter(AccessDecision::isGranting)
                    .flatMap(decision -> decision.getNextHops().stream())
                    .collect(Collectors.toCollection(HashSet::new));
            nextHops.remove(message.getSource());
            for (InetAddress nextHop : nextHops) {
                if (!this.offerSessionInitialization(nextHop, pattern, decisions)) {
                    return;
                }
            }
            long serviceTime = TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - arrivalTime);
            if (decisions.stream().anyMatch(AccessDecision::isGranting)) {
                System.out.printf("[PDP] Grant: %s -> %s. (took %d µs)\n", message.getSource(), nextHops,
                        serviceTime);
            } else {
                System.out.printf("[PDP] Deny: %s. (took %d µs)\n", message.getSource(), serviceTime);
            }
        } else if (accessControlMessage instanceof AccessVerificationRequestMessage message) {
            // Verify signature
            if (!this.authenticationClient.verifyMessage(message) || !message.hasPayload()) {
                return;
            }

            // State per submitted access decision whether this PDP holds the same decision for the requested flow
            List<AccessDecisionVerdict> verdicts = this.evaluationManager.verifyDecisions(message.getRequestPattern(),
                    message.getPayload());

            // Send the verdicts to the requester only, i.e. without initializing sessions at the next hop PEPs
            AccessVerificationMessage verificationMessage = new AccessVerificationMessage(message.getSource(), null,
                    message.getRequestPattern(), verdicts);
            Optional<AccessControlMessage<?>> optionalSignedMessage = authenticationClient.signMessage(verificationMessage);
            if (optionalSignedMessage.isEmpty()) {
                System.out.println("[PDP] Signing failed.");
                return;
            }
            this.egressQueue.offer(optionalSignedMessage.get());
            long confirmedDecisions = verdicts.stream().filter(AccessDecisionVerdict::isVerified).count();
            System.out.printf("[PDP] Verify: %d of %d decisions confirmed for %s. (took %d µs)\n",
                    confirmedDecisions, verdicts.size(), message.getSource(),
                    TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - arrivalTime));
        } else {
            System.out.println("[PDP] Unknown message type.");
        }
    }

    /**
     * Signs a session initialization containing the given access decisions and queues it for the given PEP.
     *
     * @param destination the address of the PEP receiving the session initialization
     * @param pattern     the access request pattern of the answered access request
     * @param decisions   the access decisions to be sent
     * @return {@code true} if the session initialization was queued, {@code false} if signing failed.
     */
    private boolean offerSessionInitialization(InetAddress destination, AccessRequestPattern pattern,
                                               List<AccessDecision> decisions) {
        AccessDecisionMessage decisionMessage = new AccessDecisionMessage(destination, null, pattern, decisions);
        Optional<AccessControlMessage<?>> optionalSignedMessage = this.authenticationClient.signMessage(decisionMessage);
        if (optionalSignedMessage.isEmpty()) {
            System.out.println("[PDP] Signing failed.");
            return false;
        }
        this.egressQueue.offer(optionalSignedMessage.get());
        return true;
    }
}
