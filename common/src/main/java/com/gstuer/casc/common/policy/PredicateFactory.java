package com.gstuer.casc.common.policy;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.predicate.PolicyPredicate;
import com.gstuer.casc.common.attribute.predicate.numeric.LongOperator;
import com.gstuer.casc.common.attribute.predicate.numeric.UnivariateNumericPredicate;
import com.gstuer.casc.common.attribute.predicate.tree.AndTree;
import com.gstuer.casc.common.attribute.predicate.tree.NotNode;
import com.gstuer.casc.common.attribute.predicate.tree.OrTree;
import com.gstuer.casc.common.attribute.predicate.tree.XorTree;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Objects;
import java.util.Set;
import java.util.function.BinaryOperator;

/**
 * Reads the auxiliary precondition of a {@link PolicyDefinition policy definition}. The auxiliary precondition is a list
 * of predicates that all have to hold, each of which is a predicate tree. The inner nodes of a tree are the logical
 * connectives {@code and}, {@code or}, and {@code xor} with a list of {@code operands}, and {@code not} with one
 * {@code operand}. The leaves are {@code numeric} predicates over one attribute. A member that is unknown is rejected, as
 * a misspelled predicate must not change what a policy requires.
 */
public final class PredicateFactory {
    private PredicateFactory() {
        throw new AssertionError("No instances of this utility class allowed.");
    }

    /**
     * Reads an auxiliary precondition.
     *
     * @param auxiliary the JSON representation of the auxiliary precondition, which states at least one predicate
     * @return the predicate of the auxiliary precondition.
     * @throws IllegalArgumentException if the representation states no valid auxiliary precondition
     */
    public static PolicyPredicate createFrom(JsonArray auxiliary) {
        return combine(auxiliary, AndTree::new);
    }

    private static PolicyPredicate combine(JsonArray operands, BinaryOperator<PolicyPredicate> connective) {
        PolicyPredicate predicate = null;
        for (JsonElement operand : operands) {
            PolicyPredicate operandPredicate = createPredicate(operand.getAsJsonObject());
            predicate = Objects.isNull(predicate) ? operandPredicate : connective.apply(predicate, operandPredicate);
        }
        if (Objects.isNull(predicate)) {
            throw new IllegalArgumentException("A predicate states no operands.");
        }
        return predicate;
    }

    private static PolicyPredicate createPredicate(JsonObject predicate) {
        JsonElement type = predicate.get("type");
        if (Objects.isNull(type)) {
            throw new IllegalArgumentException("A predicate states no type.");
        }
        return switch (type.getAsString()) {
            case "and" -> createConnective(predicate, AndTree::new);
            case "or" -> createConnective(predicate, OrTree::new);
            case "xor" -> createConnective(predicate, XorTree::new);
            case "not" -> createNegation(predicate);
            case "numeric" -> createNumericPredicate(predicate);
            default -> throw new IllegalArgumentException("Unknown predicate: " + type.getAsString());
        };
    }

    private static PolicyPredicate createConnective(JsonObject predicate, BinaryOperator<PolicyPredicate> connective) {
        requireMembers(predicate, Set.of("type", "operands"));
        JsonElement operands = predicate.get("operands");
        if (Objects.isNull(operands) || operands.getAsJsonArray().size() < 2) {
            throw new IllegalArgumentException("A logical connective states at least two operands.");
        }
        return combine(operands.getAsJsonArray(), connective);
    }

    private static PolicyPredicate createNegation(JsonObject predicate) {
        requireMembers(predicate, Set.of("type", "operand"));
        JsonElement operand = predicate.get("operand");
        if (Objects.isNull(operand)) {
            throw new IllegalArgumentException("A negation states no operand.");
        }
        return new NotNode(createPredicate(operand.getAsJsonObject()));
    }

    private static PolicyPredicate createNumericPredicate(JsonObject predicate) {
        requireMembers(predicate, Set.of("type", "attribute", "provider", "operator", "value"));
        for (String member : Set.of("attribute", "provider", "operator", "value")) {
            if (!predicate.has(member)) {
                throw new IllegalArgumentException("A numeric predicate states no " + member + ".");
            }
        }
        try {
            AttributeIdentifier identifier = new AttributeIdentifier(predicate.get("attribute").getAsString(),
                    InetAddress.getByName(predicate.get("provider").getAsString()));
            return new UnivariateNumericPredicate<>(identifier, LongOperator.valueOf(predicate.get("operator").getAsString()),
                    predicate.get("value").getAsLong());
        } catch (UnknownHostException exception) {
            throw new IllegalArgumentException("The provider of an attribute is no address.", exception);
        }
    }

    private static void requireMembers(JsonObject object, Set<String> allowedMembers) {
        for (String member : object.keySet()) {
            if (!allowedMembers.contains(member)) {
                throw new IllegalArgumentException("Unknown member of a predicate: " + member);
            }
        }
    }
}
