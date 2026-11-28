package com.gstuer.casc.pasp;

import com.google.gson.JsonParseException;
import com.gstuer.casc.common.policy.PolicyDefinition;
import com.gstuer.casc.common.serialization.JsonProcessor;
import com.gstuer.casc.common.serialization.SerializationException;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Represents the access control policies a PASP administers and the PDPs it distributes them to, which it reads from a
 * JSON document:
 * <pre>
 * {
 *   "pdps": ["192.168.0.64"],
 *   "policies": [
 *     {
 *       "id": "sv",
 *       "action": "GRANT",
 *       "nexthop": ["192.168.0.61"],
 *       "maxValidity": "PT2H",
 *       "flow": {"type": "ethernet", "source": "2c:cf:67:a8:51:24", "etherType": "0x88BA"}
 *     }
 *   ]
 * }
 * </pre>
 * A policy is specified by a {@link PolicyDefinition}. It applies to all PDPs unless it restricts itself to some of them
 * by a member {@code pdps}, so that the PDPs of a PASP may administer deviating policy sets.
 *
 * @param pdps     the addresses of the PDPs this PASP distributes policies to
 * @param policies the policies this PASP administers
 */
public record PolicyConfiguration(List<String> pdps, List<PolicyDefinition> policies) {
    /**
     * Reads a policy configuration from the content of a JSON document.
     *
     * @param document the content of the JSON document
     * @return the valid policy configuration stated by the document.
     * @throws IllegalArgumentException if the document states no valid policy configuration
     */
    public static PolicyConfiguration readFrom(byte[] document) {
        PolicyConfiguration configuration;
        try {
            configuration = new JsonProcessor().convertToObject(new String(document, StandardCharsets.UTF_8),
                    PolicyConfiguration.class);
        } catch (SerializationException | JsonParseException exception) {
            throw new IllegalArgumentException("The policy configuration is no valid JSON document: "
                    + exception.getMessage(), exception);
        }
        if (Objects.isNull(configuration) || Objects.isNull(configuration.pdps())
                || Objects.isNull(configuration.policies())) {
            throw new IllegalArgumentException("The policy configuration states no PDPs or no policies.");
        }
        configuration.validate();
        return configuration;
    }

    /**
     * Validates that all policies are valid, that their identifiers are unique, and that they refer to known PDPs. The
     * coherence of the policy pair of a bidirectional exchange is a domain-specific property that is not validated.
     */
    private void validate() {
        Set<InetAddress> addresses = new HashSet<>(this.getPdpAddresses());
        Set<String> identifiers = new HashSet<>();
        for (PolicyDefinition policy : this.policies) {
            policy.constructPolicy();
            if (!identifiers.add(policy.id())) {
                throw new IllegalArgumentException("Policy \"" + policy.id() + "\" is stated more than once.");
            }
            if (Objects.nonNull(policy.pdps()) && !addresses.containsAll(parseAddresses(policy.pdps()))) {
                throw new IllegalArgumentException("Policy \"" + policy.id() + "\" refers to an unknown PDP.");
            }
        }
    }

    /**
     * Gets the addresses of the PDPs this PASP distributes policies to.
     *
     * @return the addresses of the PDPs.
     */
    public List<InetAddress> getPdpAddresses() {
        return parseAddresses(this.pdps);
    }

    /**
     * Gets the policies that apply to a PDP, in the form in which they are exchanged with it.
     *
     * @param pdp the address of the PDP
     * @return the policies of the PDP by their identifiers, in the order of this configuration.
     */
    public Map<String, PolicyDefinition> getPoliciesOf(InetAddress pdp) {
        Map<String, PolicyDefinition> pdpPolicies = new LinkedHashMap<>();
        for (PolicyDefinition policy : this.policies) {
            if (Objects.isNull(policy.pdps()) || parseAddresses(policy.pdps()).contains(pdp)) {
                pdpPolicies.put(policy.id(), policy.constructExchangedDefinition());
            }
        }
        return pdpPolicies;
    }

    private static List<InetAddress> parseAddresses(List<String> addresses) {
        List<InetAddress> parsedAddresses = new ArrayList<>();
        for (String address : addresses) {
            try {
                parsedAddresses.add(InetAddress.getByName(address));
            } catch (UnknownHostException exception) {
                throw new IllegalArgumentException("No address of a PDP: " + address, exception);
            }
        }
        return parsedAddresses;
    }
}
