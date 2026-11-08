package com.gstuer.casc.common.attribute.predicate.tree;

import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.PolicyAttribute;
import com.gstuer.casc.common.attribute.predicate.PolicyPredicate;
import com.gstuer.casc.common.attribute.predicate.UnavailableAttributeException;

import java.util.Map;
import java.util.Set;

/**
 * Represents the unary node of a {@link PredicateTree tree of predicates} that uses the logical NOT-operator to
 * evaluate its underlying {@link PolicyPredicate policy predicate}.
 */
public class NotNode extends PolicyPredicate {
    private final PolicyPredicate child;

    /**
     * Constructs a new {@link NotNode}.
     *
     * @param child child node of the tree
     */
    public NotNode(PolicyPredicate child) {
        this.child = child;
    }

    @Override
    public Evaluation evaluate(Map<AttributeIdentifier, PolicyAttribute<?>> attributes) throws UnavailableAttributeException {
        // Evaluate child predicate
        // An unavailable attribute value is not negated, so that it cannot satisfy the predicate
        Evaluation evaluation = this.child.evaluate(attributes);

        // Derive evaluation from child
        // The result depends on the same attribute values as the result of the child, thus both are valid equally long
        return new Evaluation(!evaluation.isPositive(), evaluation.getEndOfValidity());
    }

    @Override
    public Set<AttributeIdentifier> getRequiredAttributeIdentifiers() {
        return this.child.getRequiredAttributeIdentifiers();
    }
}
