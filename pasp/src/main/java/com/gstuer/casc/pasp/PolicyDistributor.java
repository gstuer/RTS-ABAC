package com.gstuer.casc.pasp;

import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.PolicyExchangeMessage;
import com.gstuer.casc.common.policy.PolicyDefinition;
import com.gstuer.casc.common.policy.PolicyExchange;
import com.gstuer.casc.common.policy.PolicyExchangeAcknowledgement;

import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.BlockingDeque;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingDeque;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Distributes the policy exchanges of a PASP to one PDP. The parts are transmitted one after another, and a part is
 * repeated until the PDP acknowledges it, as a PDP must not miss a change of a policy. A PDP therefore receives the
 * changes in the order in which they were made, also if it is unreachable for some time.
 */
public class PolicyDistributor implements Runnable {
    private static final int MAX_PART_SIZE = 8 * 1024;
    private static final Duration RETRY_PERIOD = Duration.ofMillis(250);
    private static final int UNREACHABLE_REPORT_ATTEMPT = 8;

    private final InetAddress pdp;
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> messageEgress;
    private final AtomicLong exchangeNumbers;
    private final BlockingDeque<List<PolicyExchange>> exchanges;
    private final Object acknowledgementMonitor;
    private PolicyExchangeAcknowledgement awaitedAcknowledgement;
    private boolean isSuperseded;
    private volatile boolean isRunning;

    /**
     * Constructs a new distributor.
     *
     * @param pdp                  the address of the PDP
     * @param authenticationClient the client used to sign the policy exchange
     * @param messageEgress        the queue of outbound messages
     * @param exchangeNumbers      the source of the numbers of policy exchanges of this PASP
     */
    public PolicyDistributor(InetAddress pdp, AuthenticationClient authenticationClient,
                             BlockingQueue<AccessControlMessage<?>> messageEgress, AtomicLong exchangeNumbers) {
        this.pdp = Objects.requireNonNull(pdp);
        this.authenticationClient = Objects.requireNonNull(authenticationClient);
        this.messageEgress = Objects.requireNonNull(messageEgress);
        this.exchangeNumbers = Objects.requireNonNull(exchangeNumbers);
        this.exchanges = new LinkedBlockingDeque<>();
        this.acknowledgementMonitor = new Object();
        this.isRunning = true;
    }

    /**
     * Queues an incremental policy exchange.
     *
     * @param policies        the created or modified policies
     * @param removedPolicies the identifiers of the removed policies
     */
    public void distributeIncrementally(Collection<PolicyDefinition> policies, Collection<String> removedPolicies) {
        this.exchanges.offer(this.constructParts(false, policies, removedPolicies));
    }

    /**
     * Queues a complete policy exchange, which supersedes all policy exchanges that are not finished yet, as it states
     * all policies of the PDP.
     *
     * @param policies all policies of the PDP
     */
    public void distributeCompletely(Collection<PolicyDefinition> policies) {
        synchronized (this.acknowledgementMonitor) {
            this.exchanges.clear();
            this.exchanges.offer(this.constructParts(true, policies, List.of()));
            this.isSuperseded = true;
            this.acknowledgementMonitor.notifyAll();
        }
    }

    /**
     * Processes the acknowledgement of a part of a policy exchange.
     *
     * @param acknowledgement the acknowledgement of the PDP
     */
    public void processAcknowledgement(PolicyExchangeAcknowledgement acknowledgement) {
        synchronized (this.acknowledgementMonitor) {
            if (acknowledgement.equals(this.awaitedAcknowledgement)) {
                this.awaitedAcknowledgement = null;
                this.acknowledgementMonitor.notifyAll();
            }
        }
    }

    /**
     * Stops this distributor after the part it currently transmits.
     */
    public void stop() {
        this.isRunning = false;
        synchronized (this.acknowledgementMonitor) {
            this.isSuperseded = true;
            this.acknowledgementMonitor.notifyAll();
        }
    }

    @Override
    public void run() {
        while (this.isRunning) {
            try {
                List<PolicyExchange> parts = this.exchanges.poll(RETRY_PERIOD.toMillis(),
                        TimeUnit.MILLISECONDS);
                if (Objects.isNull(parts)) {
                    continue;
                }
                synchronized (this.acknowledgementMonitor) {
                    this.isSuperseded = false;
                }
                boolean isAcknowledged = true;
                for (PolicyExchange part : parts) {
                    isAcknowledged = this.transmit(part);
                    if (!isAcknowledged) {
                        break;
                    }
                }
                if (isAcknowledged) {
                    System.out.printf("[PASP] %s policy exchange %d of %d parts acknowledged by %s.\n",
                            parts.get(0).complete() ? "Complete" : "Incremental", parts.get(0).exchange(), parts.size(),
                            this.pdp.getHostAddress());
                }
            } catch (InterruptedException exception) {
                return;
            }
        }
    }

    /**
     * Transmits a part until the PDP acknowledges it or a complete policy exchange supersedes it.
     *
     * @param part the part to be transmitted
     * @return {@code true} if the part was acknowledged, {@code false} if it was superseded.
     */
    private boolean transmit(PolicyExchange part) throws InterruptedException {
        PolicyExchangeAcknowledgement acknowledgement = new PolicyExchangeAcknowledgement(part.exchange(), part.part());
        synchronized (this.acknowledgementMonitor) {
            this.awaitedAcknowledgement = acknowledgement;
            for (int attempt = 1; Objects.nonNull(this.awaitedAcknowledgement); attempt++) {
                if (this.isSuperseded) {
                    return false;
                }
                this.authenticationClient.signMessage(new PolicyExchangeMessage(this.pdp, null, part))
                        .ifPresent(this.messageEgress::offer);
                if (attempt == UNREACHABLE_REPORT_ATTEMPT) {
                    System.err.printf("[PASP] %s does not acknowledge the policy exchange, which is repeated.\n",
                            this.pdp.getHostAddress());
                }
                this.acknowledgementMonitor.wait(RETRY_PERIOD.toMillis());
            }
        }
        return true;
    }

    /**
     * Splits a policy exchange into parts, each of which fits into a datagram without being fragmented excessively.
     *
     * @param complete        whether this is a complete policy exchange
     * @param policies        the policies of the policy exchange
     * @param removedPolicies the identifiers of the removed policies
     * @return the parts of the policy exchange, of which there is at least one.
     */
    private List<PolicyExchange> constructParts(boolean complete, Collection<PolicyDefinition> policies,
                                                Collection<String> removedPolicies) {
        List<List<PolicyDefinition>> policyParts = new ArrayList<>();
        List<PolicyDefinition> policyPart = new ArrayList<>();
        int partSize = 0;
        for (PolicyDefinition policy : policies) {
            int policySize = policy.getSigningData().length;
            if (!policyPart.isEmpty() && partSize + policySize > MAX_PART_SIZE) {
                policyParts.add(policyPart);
                policyPart = new ArrayList<>();
                partSize = 0;
            }
            policyPart.add(policy);
            partSize += policySize;
        }
        policyParts.add(policyPart);

        // The removals are stated in the last part, as their number and size are small compared to the policies
        long exchange = this.exchangeNumbers.incrementAndGet();
        List<PolicyExchange> parts = new ArrayList<>();
        for (int index = 0; index < policyParts.size(); index++) {
            boolean isLastPart = index == policyParts.size() - 1;
            parts.add(new PolicyExchange(exchange, index, policyParts.size(), complete, policyParts.get(index),
                    isLastPart ? List.copyOf(removedPolicies) : List.of()));
        }
        return parts;
    }
}
