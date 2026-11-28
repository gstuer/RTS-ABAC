package com.gstuer.casc.pdp;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessPolicy;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.pdp.attribute.AttributeSubscriber;
import com.gstuer.casc.common.attribute.PolicyAttribute;
import com.gstuer.casc.common.attribute.predicate.PolicyPredicate;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

public class PolicyEvaluator implements Runnable {
    // Exceeds the time a PEP renews an access decision before its expiry by more than the clock offset between them,
    // so that the PEP receives the successor rather than the expiring decision.
    private final static long REFRESH_THRESHOLD = 450;
    private final static long SLEEP_OFFSET = 400;
    private final static long EVALUATION_PAUSE = 10;

    private final AccessPolicy policy;
    private final AttributeSubscriber attributeSubscriber;
    private volatile AccessDecision decision;
    private volatile Thread thread;

    public PolicyEvaluator(AccessPolicy policy, AttributeSubscriber attributeSubscriber) {
        this.policy = policy;
        this.decision = policy.evaluate(Map.of());
        this.attributeSubscriber = attributeSubscriber;

        // Subscribe to all required attributes
        PolicyPredicate predicate = policy.getPredicate();
        predicate.getRequiredAttributeIdentifiers().forEach(this.attributeSubscriber::subscribe);
    }

    public AccessPolicy getPolicy() {
        return this.policy;
    }

    /**
     * Gets the current access decision of the policy of this evaluator. A decision that has just expired is derived
     * anew rather than returned, as an access request must not find a policy without a decision: it would be answered
     * as if no policy matched.
     *
     * @return the current access decision.
     */
    public AccessDecision getDecision() {
        if (!this.decision.isValid()) {
            this.evaluate();
        }
        return this.decision;
    }

    /**
     * Starts the periodic evaluation of this evaluator in a new thread. If the periodic evaluation is already in
     * progress and the associated thread is still alive, nothing happens.
     */
    public void startPeriodicEvaluation() {
        if (this.thread != null && this.thread.isAlive()) {
            // Updating is already in progress
            return;
        }
        this.thread = new Thread(this);
        this.thread.start();
    }

    /**
     * Stops the periodic evaluation of this evaluator.
     */
    public void stopPeriodicEvaluation() {
        // Stop update loop and detach thread from this evaluator. The thread is interrupted, as it would otherwise
        // wait for the expiry of a decision whose period of validity may be long.
        Thread evaluationThread = this.thread;
        this.thread = null;
        if (Objects.nonNull(evaluationThread)) {
            evaluationThread.interrupt();
        }
    }

    @Override
    public void run() {
        while (this.thread != null) {
            long timeLeft = Instant.now().until(decision.getValidUntil(), TimeUnit.MILLISECONDS.toChronoUnit());
            try {
                if (timeLeft < REFRESH_THRESHOLD) {
                    // An evaluation does not extend the decision as long as no newer attribute value is available
                    this.evaluate();
                    Thread.sleep(EVALUATION_PAUSE);
                    continue;
                }
                Thread.sleep(timeLeft - SLEEP_OFFSET);
            } catch (InterruptedException exception) {
                // The thread was stopped by an external signal.
                this.thread = null;
                break;
            }
        }
    }

    /**
     * Evaluates the policy of this evaluator and sets the decision accordingly.
     */
    protected void evaluate() {
        PolicyPredicate predicate = this.policy.getPredicate();
        Map<AttributeIdentifier, PolicyAttribute<?>> attributes = this.attributeSubscriber.get(predicate.getRequiredAttributeIdentifiers());
        this.decision = this.policy.evaluate(attributes);
    }
}
