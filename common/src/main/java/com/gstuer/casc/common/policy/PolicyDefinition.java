package com.gstuer.casc.common.policy;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessPolicy;
import com.gstuer.casc.common.attribute.predicate.PolicyPredicate;
import com.gstuer.casc.common.attribute.predicate.StaticResultPredicate;
import com.gstuer.casc.common.cryptography.Signable;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.serialization.JsonProcessor;
import com.gstuer.casc.common.serialization.SerializationException;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Represents an access control policy as a policy administration and storage point (PASP) administers it and as it is
 * exchanged with a policy decision point (PDP). A policy is stated in the following form:
 * <pre>
 * {
 *   "id": "mms-1",
 *   "action": "GRANT",
 *   "nexthop": ["192.168.0.61"],
 *   "flow": {
 *     "type": "ethernet",
 *     "source": "2c:cf:67:a8:51:24",
 *     "enclosed": {"type": "tcp", "destinationPort": 102}
 *   },
 *   "auxiliary": [
 *     {"type": "not", "operand": {
 *       "type": "numeric", "attribute": "intruded", "provider": "192.168.0.100", "operator": "EQUAL", "value": 1
 *     }}
 *   ]
 * }
 * </pre>
 * A field of a flow pattern that is not stated is unconstrained. The auxiliary precondition is a list of predicates that
 * all have to hold. A policy without an auxiliary precondition is static, and it states a non-attribute-related
 * maximum time of validity as {@code maxValidity} instead.
 *
 * @param id          the identifier of the policy, by which a PASP and a PDP refer to it
 * @param action      the action of the policy, which is either {@code GRANT} or {@code DENY}
 * @param nexthop     the addresses of the PEPs that receive the data frames of a granted flow
 * @param maxValidity the maximum time of validity of a static policy
 * @param flow        the flow pattern of the policy, as read by {@link FlowPatternFactory}
 * @param auxiliary   the auxiliary precondition of the policy, as read by {@link PredicateFactory}
 * @param pdps        the addresses of the PDPs this policy is restricted to, or {@code null} if it applies to all PDPs
 */
public record PolicyDefinition(String id, String action, List<String> nexthop, Duration maxValidity, JsonObject flow,
                               JsonArray auxiliary, List<String> pdps) implements Signable {
    private static final Duration MIN_VALIDITY = Duration.ofSeconds(1);

    /**
     * Constructs the policy this definition states, which a PDP evaluates.
     *
     * @return the access control policy.
     * @throws IllegalArgumentException if this definition does not state a valid policy, whose message names the policy
     */
    public AccessPolicy constructPolicy() {
        if (Objects.isNull(this.id) || this.id.isBlank()) {
            throw new IllegalArgumentException("A policy states no identifier.");
        }
        try {
            AccessDecision.Action policyAction = this.parseAction();
            List<InetAddress> nextHops = this.parseNextHops(policyAction);
            if (Objects.isNull(this.flow)) {
                throw new IllegalArgumentException("No flow pattern is stated.");
            }
            AccessRequestPattern pattern = FlowPatternFactory.createFrom(this.flow);
            return new AccessPolicy(pattern, policyAction, nextHops, this.constructPredicate());
        } catch (IllegalArgumentException | IllegalStateException | UnsupportedOperationException exception) {
            // The JSON elements of a malformed policy fail with the latter two when they are read as another type.
            throw new IllegalArgumentException("Policy \"" + this.id + "\": " + exception.getMessage(), exception);
        }
    }

    /**
     * Constructs a copy of this definition for its exchange with a PDP, which does not disclose the other PDPs.
     *
     * @return the copy of this definition without the addresses of the PDPs it is restricted to.
     */
    public PolicyDefinition constructExchangedDefinition() {
        return new PolicyDefinition(this.id, this.action, this.nexthop, this.maxValidity, this.flow, this.auxiliary, null);
    }

    private AccessDecision.Action parseAction() {
        if ("GRANT".equals(this.action)) {
            return AccessDecision.Action.GRANT;
        } else if ("DENY".equals(this.action)) {
            return AccessDecision.Action.DENY;
        }
        throw new IllegalArgumentException("The action has to be GRANT or DENY: " + this.action);
    }

    private List<InetAddress> parseNextHops(AccessDecision.Action policyAction) {
        List<InetAddress> nextHops = new ArrayList<>();
        if (Objects.nonNull(this.nexthop)) {
            for (String address : this.nexthop) {
                try {
                    nextHops.add(InetAddress.getByName(address));
                } catch (UnknownHostException exception) {
                    throw new IllegalArgumentException("The next hop is no address: " + address, exception);
                }
            }
        }
        if (policyAction == AccessDecision.Action.GRANT && nextHops.isEmpty()) {
            throw new IllegalArgumentException("A granting policy has to state its next hops.");
        }
        if (policyAction == AccessDecision.Action.DENY && !nextHops.isEmpty()) {
            throw new IllegalArgumentException("A denying policy must not state next hops.");
        }
        return nextHops;
    }

    private PolicyPredicate constructPredicate() {
        boolean hasAuxiliaryPrecondition = Objects.nonNull(this.auxiliary) && !this.auxiliary.isEmpty();
        if (hasAuxiliaryPrecondition == Objects.nonNull(this.maxValidity)) {
            throw new IllegalArgumentException("A policy states either an auxiliary precondition or a maximum time of"
                    + " validity.");
        }
        if (hasAuxiliaryPrecondition) {
            return PredicateFactory.createFrom(this.auxiliary);
        }
        // A shorter period does not leave a PDP and a PEP the time to renew an access decision ahead of its expiry.
        if (this.maxValidity.compareTo(MIN_VALIDITY) < 0) {
            throw new IllegalArgumentException("The maximum time of validity has to be at least " + MIN_VALIDITY + ".");
        }
        return new StaticResultPredicate(true, this.maxValidity);
    }

    @Override
    public byte[] getSigningData() {
        try {
            return new JsonProcessor().serialize(this);
        } catch (SerializationException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
