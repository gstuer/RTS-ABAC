package com.gstuer.casc.pdp;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessDecisionVerdict;
import com.gstuer.casc.common.AccessPolicy;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.pdp.attribute.AttributeSubscriber;
import com.gstuer.casc.common.pattern.AccessRequestPattern;

import java.time.Instant;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

public class EvaluationManager {
    private static final long DEFAULT_DECISION_VALIDITY_MILLISECONDS = TimeUnit.SECONDS.toMillis(60);

    private final Map<String, PolicyEvaluator> policyEvaluators;
    private final AttributeSubscriber attributeSubscriber;

    public EvaluationManager(AttributeSubscriber attributeSubscriber) {
        this.policyEvaluators = new ConcurrentHashMap<>();
        this.attributeSubscriber = attributeSubscriber;
    }

    /**
     * Gets the access decisions of all policies whose flow pattern matches the given access request pattern. The
     * decisions of non-applicable policies are included, as they keep an enforcing PEP from mistaking the absence of
     * an applicable policy for the absence of a decision. The conflicts between the returned decisions are not
     * resolved here, as their resolution depends on the individual data frame and is a task of the enforcing PEP.
     *
     * @param pattern the access request pattern of an access request
     * @return the matching access decisions, or the default access decision if no policy matches the pattern.
     */
    public List<AccessDecision> getDecisions(AccessRequestPattern pattern) {
        List<AccessDecision> matchingDecisions = this.getMatchingDecisions(pattern);

        // If no policy matches the access request pattern, the requesting PEP receives the default access decision.
        if (matchingDecisions.isEmpty()) {
            return List.of(constructDefaultDecision(pattern));
        }
        return matchingDecisions;
    }

    /**
     * Verifies the access decisions of a session initialization that a PEP received from another PDP. Each decision is
     * confirmed if this PDP holds the same decision, and only if the decisions include each decision this PDP holds
     * for the access request pattern of the session initialization: a compromised PDP could otherwise leave out a more
     * specific decision that denies the flow, or the denying one of two conflicting decisions, and have the remaining
     * decisions confirmed. The conflicts between the decisions are not resolved here, as their resolution depends on
     * the individual data frame and is a task of the enforcing PEP.
     *
     * @param requestPattern the access request pattern that the session initialization answers
     * @param decisions      the access decisions of the session initialization
     * @return one verdict per access decision, in the order of the given decisions.
     */
    public List<AccessDecisionVerdict> verifyDecisions(AccessRequestPattern requestPattern,
                                                       Collection<AccessDecision> decisions) {
        Set<AccessDecision.Authorization> submittedAuthorizations = decisions.stream()
                .map(AccessDecision::getAuthorization)
                .collect(Collectors.toUnmodifiableSet());
        boolean isComplete = this.getMatchingDecisions(requestPattern).stream()
                .allMatch(ownDecision -> submittedAuthorizations.contains(ownDecision.getAuthorization()));
        return decisions.stream()
                .map(decision -> isComplete ? this.verifyDecision(decision) : constructRejection(decision))
                .toList();
    }

    private static AccessDecisionVerdict constructRejection(AccessDecision decision) {
        return new AccessDecisionVerdict(decision, false, decision.getValidUntil());
    }

    /**
     * Verifies a single access decision against the access decisions of this PDP. A decision is confirmed by an own
     * decision of an equal flow pattern that takes the same action for the same next hops, as the two PDPs then
     * evaluated the same policy for the same flow. A deviating action or next hop indicates a fault, a compromise,
     * or an attribute value that changed between the two evaluations. An own decision of a more general flow pattern
     * does not confirm the decision, as this PDP may hold a more specific decision that denies the flow in question.
     * The default access decision does not contribute either, as a verification compares the policy sets of two PDPs
     * rather than the fallback of a PDP that administers no policy for the flow at all.
     *
     * @param decision the access decision to be verified
     * @return the verdict for the given access decision.
     */
    private AccessDecisionVerdict verifyDecision(AccessDecision decision) {
        Optional<AccessDecision> optionalDecision = this.getMatchingDecisions(decision.getPattern()).stream()
                .filter(ownDecision -> ownDecision.getPattern().equals(decision.getPattern())
                        && ownDecision.getAction() == decision.getAction()
                        && ownDecision.getNextHops().equals(decision.getNextHops()))
                .findFirst();

        // A verdict holds until the earlier of the two access decisions expires, as neither PDP vouches for its
        // decision beyond its own period of validity. A negative verdict holds until the verified decision expires,
        // after which the PEP receives a session initialization that is verified anew.
        Instant validUntil = optionalDecision.map(AccessDecision::getValidUntil)
                .filter(decision.getValidUntil()::isAfter)
                .orElse(decision.getValidUntil());
        return new AccessDecisionVerdict(decision, optionalDecision.isPresent(), validUntil);
    }

    /**
     * Gets the access decisions of all policies whose flow pattern matches the given access request pattern and
     * whose period of validity has not elapsed, in a deterministic order.
     *
     * @param pattern the access request pattern to be matched
     * @return the matching access decisions.
     */
    private List<AccessDecision> getMatchingDecisions(AccessRequestPattern pattern) {
        return this.policyEvaluators.values().parallelStream()
                .map(PolicyEvaluator::getDecision)
                .filter(decision -> pattern.contains(decision.getPattern()) && decision.isValid())
                .sorted()
                .toList();
    }

    /**
     * Constructs the default access decision for an access request pattern that no policy matches. As the decision
     * denies access, its next hop set is empty. Its derivation does not involve attribute values, so that its
     * validity is not constrained by attribute expiry but by a non-attribute-related maximum time of validity.
     *
     * @param pattern the access request pattern the default decision matches exactly
     * @return the default access decision.
     */
    private static AccessDecision constructDefaultDecision(AccessRequestPattern pattern) {
        return new AccessDecision(pattern, AccessDecision.Action.DENY, Set.of(),
                Instant.now().plusMillis(DEFAULT_DECISION_VALIDITY_MILLISECONDS));
    }

    /**
     * Adds an access control policy to be evaluated by this evaluation manager. Two policies may share an equal flow
     * pattern, as their decisions are conflicting decisions that an enforcing PEP resolves into a composite decision.
     * The coherence of the policy set is a property of the set rather than of an individual policy and its
     * validation is a task of the PASP.
     *
     * @param policy the access control policy to be added
     */
    public void addPolicy(AccessPolicy policy) {
        this.setPolicy(UUID.randomUUID().toString(), policy);
    }

    /**
     * Creates or replaces the access control policy of a given identifier. The access decisions that were derived from
     * a replaced policy stay in effect at the PEPs until their period of validity elapses.
     *
     * @param identifier the identifier of the policy
     * @param policy     the access control policy to be evaluated
     */
    public synchronized void setPolicy(String identifier, AccessPolicy policy) {
        // Create new policy evaluator and start its periodic evaluation.
        PolicyEvaluator policyEvaluator = new PolicyEvaluator(policy, this.attributeSubscriber);
        policyEvaluator.startPeriodicEvaluation();
        PolicyEvaluator previousEvaluator = this.policyEvaluators.put(identifier, policyEvaluator);
        if (Objects.nonNull(previousEvaluator)) {
            this.stopEvaluator(previousEvaluator);
        }
    }

    /**
     * Removes the access control policy of a given identifier. The access decisions that were derived from it stay in
     * effect at the PEPs until their period of validity elapses.
     *
     * @param identifier the identifier of the policy
     */
    public synchronized void removePolicy(String identifier) {
        PolicyEvaluator policyEvaluator = this.policyEvaluators.remove(identifier);
        if (Objects.nonNull(policyEvaluator)) {
            this.stopEvaluator(policyEvaluator);
        }
    }

    /**
     * Stops a policy evaluator that was removed, and unsubscribes the attributes that no other policy requires.
     *
     * @param policyEvaluator the removed policy evaluator
     */
    private void stopEvaluator(PolicyEvaluator policyEvaluator) {
        policyEvaluator.stopPeriodicEvaluation();
        Set<AttributeIdentifier> attributes = new HashSet<>(policyEvaluator.getPolicy().getPredicate()
                .getRequiredAttributeIdentifiers());
        this.policyEvaluators.values().forEach(evaluator -> attributes.removeAll(evaluator.getPolicy().getPredicate()
                .getRequiredAttributeIdentifiers()));
        attributes.forEach(this.attributeSubscriber::unsubscribe);
    }
}
