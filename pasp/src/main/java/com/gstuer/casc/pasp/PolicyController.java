package com.gstuer.casc.pasp;

import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.cryptography.Authenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.KeyExchangeMessage;
import com.gstuer.casc.common.message.KeyExchangeRequestMessage;
import com.gstuer.casc.common.message.PolicyExchangeAcknowledgementMessage;
import com.gstuer.casc.common.message.PolicyExchangeRequestMessage;
import com.gstuer.casc.common.policy.PolicyDefinition;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Serves the access control policies of a policy administration and storage point (PASP). It realises the static
 * authorization by taking over a modified policy configuration, for which it distributes the created, modified, and
 * removed policies to the PDPs via an incremental policy exchange, and it answers the requests of the PDPs for a complete
 * policy exchange.
 */
public class PolicyController {
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> egressQueue;
    private final AtomicLong exchangeNumbers;
    private final Map<InetAddress, PolicyDistributor> distributors;
    private PolicyConfiguration configuration;

    /**
     * Constructs a new {@link PolicyController} that administers the given policies.
     *
     * @param egressQueue             the queue of outbound access control messages
     * @param authenticationAuthority the address of the authentication authority
     * @param authenticator           the authenticator used to sign and verify messages
     * @param configuration           the initial policy configuration
     */
    public PolicyController(BlockingQueue<AccessControlMessage<?>> egressQueue, InetAddress authenticationAuthority,
                            Authenticator<?, ?> authenticator, PolicyConfiguration configuration) {
        this.egressQueue = Objects.requireNonNull(egressQueue);
        this.authenticationClient = new AuthenticationClient(authenticationAuthority, authenticator, egressQueue);
        // The numbers increase across restarts, so that a PDP does not mistake a policy exchange for an outdated one.
        this.exchangeNumbers = new AtomicLong(System.currentTimeMillis());
        this.distributors = new ConcurrentHashMap<>();
        this.configuration = Objects.requireNonNull(configuration);
        configuration.getPdpAddresses().forEach(this::startDistributor);
        configuration.policies().forEach(policy -> System.out.printf("[PASP] Administering policy \"%s\".\n", policy.id()));
    }

    /**
     * Handles an incoming access control message.
     *
     * @param accessControlMessage the received access control message
     */
    public void handleRequest(AccessControlMessage<?> accessControlMessage) {
        if (accessControlMessage instanceof PolicyExchangeRequestMessage message) {
            if (this.authenticationClient.verifyMessage(message) && message.hasPayload()) {
                this.processRequest(message.getSource());
            }
        } else if (accessControlMessage instanceof PolicyExchangeAcknowledgementMessage message) {
            if (this.authenticationClient.verifyMessage(message) && message.hasPayload()) {
                PolicyDistributor distributor = this.distributors.get(message.getSource());
                if (Objects.nonNull(distributor)) {
                    distributor.processAcknowledgement(message.getPayload());
                }
            }
        } else if (accessControlMessage instanceof KeyExchangeMessage message) {
            this.authenticationClient.processMessage(message);
        } else if (accessControlMessage instanceof KeyExchangeRequestMessage message) {
            this.authenticationClient.processMessage(message);
        } else {
            System.out.println("[PASP] Unknown message type.");
        }
    }

    /**
     * Takes over a modified policy configuration and distributes the changes to the PDPs.
     *
     * @param updatedConfiguration the modified policy configuration
     */
    public synchronized void updateConfiguration(PolicyConfiguration updatedConfiguration) {
        List<InetAddress> updatedPdps = updatedConfiguration.getPdpAddresses();
        for (InetAddress pdp : Set.copyOf(this.distributors.keySet())) {
            if (!updatedPdps.contains(pdp)) {
                this.distributors.remove(pdp).stop();
            }
        }
        for (InetAddress pdp : updatedPdps) {
            if (!this.distributors.containsKey(pdp)) {
                // A new PDP receives its policies once it requests them
                this.startDistributor(pdp);
                continue;
            }
            Map<String, PolicyDefinition> previousPolicies = this.configuration.getPoliciesOf(pdp);
            Map<String, PolicyDefinition> updatedPolicies = updatedConfiguration.getPoliciesOf(pdp);
            Map<String, PolicyDefinition> changedPolicies = new HashMap<>(updatedPolicies);
            changedPolicies.entrySet().removeIf(entry -> entry.getValue().equals(previousPolicies.get(entry.getKey())));
            List<String> removedPolicies = previousPolicies.keySet().stream()
                    .filter(identifier -> !updatedPolicies.containsKey(identifier))
                    .toList();
            if (!changedPolicies.isEmpty() || !removedPolicies.isEmpty()) {
                changedPolicies.keySet().forEach(identifier -> System.out.printf("[PASP] Policy \"%s\" %s for %s.\n",
                        identifier, previousPolicies.containsKey(identifier) ? "modified" : "created",
                        pdp.getHostAddress()));
                removedPolicies.forEach(identifier -> System.out.printf("[PASP] Policy \"%s\" removed for %s.\n",
                        identifier, pdp.getHostAddress()));
                this.distributors.get(pdp).distributeIncrementally(changedPolicies.values(), removedPolicies);
            }
        }
        this.configuration = updatedConfiguration;
    }

    private synchronized void processRequest(InetAddress pdp) {
        PolicyDistributor distributor = this.distributors.get(pdp);
        if (Objects.isNull(distributor)) {
            System.out.printf("[PASP] Policy exchange request of the unknown PDP %s ignored.\n", pdp.getHostAddress());
            return;
        }
        System.out.printf("[PASP] Complete policy exchange requested by %s.\n", pdp.getHostAddress());
        distributor.distributeCompletely(this.configuration.getPoliciesOf(pdp).values());
    }

    private void startDistributor(InetAddress pdp) {
        PolicyDistributor distributor = new PolicyDistributor(pdp, this.authenticationClient, this.egressQueue,
                this.exchangeNumbers);
        this.distributors.put(pdp, distributor);
        Thread thread = new Thread(distributor);
        thread.setDaemon(true);
        thread.start();
    }
}
