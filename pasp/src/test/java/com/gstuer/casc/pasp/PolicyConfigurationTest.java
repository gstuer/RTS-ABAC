package com.gstuer.casc.pasp;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the policy configuration of a PASP, i.e. the JSON document that states its policies and PDPs.
 */
public class PolicyConfigurationTest {
    static final String POLICY = "{\"id\": \"%s\", \"action\": \"GRANT\", \"nexthop\": [\"192.168.0.61\"],"
            + " \"maxValidity\": \"%s\", \"flow\": {\"type\": \"ethernet\", \"source\": \"2c:cf:67:a8:51:24\"}%s}";

    /**
     * A policy applies to all PDPs unless it restricts itself to some of them, so that the PDPs of a PASP may administer
     * deviating policy sets, and a PDP does not learn about the PDPs a policy is restricted to.
     */
    @Test
    public void testPolicyMayBeRestrictedToSomePdps() throws Exception {
        PolicyConfiguration configuration = read(document(List.of("192.168.0.64", "192.168.0.65"),
                policy("all", "PT5S"), restrictedPolicy("restricted", "PT5S", "192.168.0.65")));

        assertEquals(Set.of("all"), configuration.getPoliciesOf(InetAddress.getByName("192.168.0.64")).keySet());
        assertEquals(Set.of("all", "restricted"), configuration.getPoliciesOf(InetAddress.getByName("192.168.0.65")).keySet());
        assertNull(configuration.getPoliciesOf(InetAddress.getByName("192.168.0.65")).get("restricted").pdps());
    }

    /**
     * A configuration that is not valid is rejected as a whole, including duplicate identifiers, as an update or a
     * removal refers to a policy by its identifier, and references to PDPs that do not exist.
     */
    @Test
    public void testInvalidConfigurationsAreRejected() {
        for (String document : List.of(
                "not json",
                "{}",
                "{\"pdps\": [\"192.168.0.64\"]}",
                "{\"policies\": []}",
                document(List.of("192.168.0.64"), policy("a", "PT5S"), policy("a", "PT6S")),
                document(List.of("192.168.0.64"), restrictedPolicy("a", "PT5S", "192.168.0.99")),
                document(List.of("192.168.0.64"), "{\"id\": \"a\"}"))) {
            assertThrows(IllegalArgumentException.class, () -> read(document), document);
        }
    }

    @Test
    public void testEmptyPolicySetIsValid() {
        assertTrue(read(document(List.of("192.168.0.64"))).policies().isEmpty());
    }

    static PolicyConfiguration read(String document) {
        return PolicyConfiguration.readFrom(document.getBytes(StandardCharsets.UTF_8));
    }

    static String policy(String identifier, String validity) {
        return POLICY.formatted(identifier, validity, "");
    }

    static String restrictedPolicy(String identifier, String validity, String pdp) {
        return POLICY.formatted(identifier, validity, ", \"pdps\": [\"" + pdp + "\"]");
    }

    static String document(List<String> pdps, String... policies) {
        return "{\"pdps\": [\"" + String.join("\", \"", pdps) + "\"], \"policies\": [" + String.join(", ", policies) + "]}";
    }
}
