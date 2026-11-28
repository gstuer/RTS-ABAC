package com.gstuer.casc.common.policy;

import com.google.common.primitives.Bytes;
import com.google.common.primitives.Ints;
import com.google.common.primitives.Longs;
import com.gstuer.casc.common.cryptography.Signable;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Represents a part of a policy exchange between a policy administration and storage point (PASP) and a policy decision
 * point (PDP). A complete policy exchange states all policies of a PDP, so that a policy it does not state is removed. An
 * incremental policy exchange states the policies that were created or modified and the identifiers of the removed ones.
 * A PASP splits a policy exchange into parts, as a message is transmitted in one datagram.
 *
 * @param exchange        the number of the policy exchange, which increases with every policy exchange of a PASP
 * @param part            the index of this part, starting at zero
 * @param parts           the number of parts of the policy exchange
 * @param complete        whether this is a complete policy exchange
 * @param policies        the policies of this part
 * @param removedPolicies the identifiers of the removed policies of this part
 */
public record PolicyExchange(long exchange, int part, int parts, boolean complete, List<PolicyDefinition> policies,
                             List<String> removedPolicies) implements Signable {
    @Override
    public byte[] getSigningData() {
        // The policies are signed in the order in which they are transmitted.
        byte[] signingData = Bytes.concat(Longs.toByteArray(this.exchange), Ints.toByteArray(this.part),
                Ints.toByteArray(this.parts), new byte[]{(byte) (this.complete ? 1 : 0)});
        for (PolicyDefinition policy : this.policies) {
            signingData = Bytes.concat(signingData, policy.getSigningData());
        }
        for (String removedPolicy : this.removedPolicies) {
            signingData = Bytes.concat(signingData, removedPolicy.getBytes(StandardCharsets.UTF_8), new byte[]{0});
        }
        return signingData;
    }
}
