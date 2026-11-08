package com.gstuer.casc.common.attribute.predicate.tree;

import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.LongAttribute;
import com.gstuer.casc.common.attribute.PolicyAttribute;
import com.gstuer.casc.common.attribute.predicate.PolicyPredicate;
import com.gstuer.casc.common.attribute.predicate.StaticResultPredicate;
import com.gstuer.casc.common.attribute.predicate.UnavailableAttributeException;
import com.gstuer.casc.common.attribute.predicate.numeric.LongOperator;
import com.gstuer.casc.common.attribute.predicate.numeric.UnivariateNumericPredicate;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the period of validity that a {@link PredicateTree tree of predicates} derives for its result. That period
 * bounds the period of validity of the access decision a PDP derives from the policy, so that a result must not
 * outlive the attribute values it was derived from: beyond them, no AASP vouches for the system state the result
 * describes.
 */
public class PredicateTreeTest {
    private PolicyPredicate shortLivedTruth;
    private PolicyPredicate longLivedTruth;
    private PolicyPredicate shortLivedFalsehood;
    private PolicyPredicate longLivedFalsehood;
    private Instant shortExpiry;

    @BeforeEach
    public void setUp() {
        this.shortLivedTruth = new StaticResultPredicate(true, Duration.ofSeconds(5));
        this.longLivedTruth = new StaticResultPredicate(true, Duration.ofSeconds(600));
        this.shortLivedFalsehood = new StaticResultPredicate(false, Duration.ofSeconds(5));
        this.longLivedFalsehood = new StaticResultPredicate(false, Duration.ofSeconds(600));
        this.shortExpiry = Instant.now().plusSeconds(5);
    }

    /**
     * A conjunction holds only while both of its operands hold, so that its result expires with the first of them.
     */
    @Test
    public void testConjunctionExpiresWithTheFirstOperand() throws Exception {
        PolicyPredicate.Evaluation evaluation = new AndTree(this.longLivedTruth, this.shortLivedTruth)
                .evaluate(Map.of());

        assertTrue(evaluation.isPositive());
        this.assertExpiresWithTheFirstOperand(evaluation);
    }

    /**
     * An exclusive disjunction depends on both of its operands regardless of their results, as the result flips as
     * soon as either of them changes. Its result therefore expires with the first of them, also if the operand that
     * expires first is the negative one.
     */
    @Test
    public void testExclusiveDisjunctionExpiresWithTheFirstOperand() throws Exception {
        PolicyPredicate.Evaluation evaluation = new XorTree(this.longLivedTruth, this.shortLivedFalsehood)
                .evaluate(Map.of());

        assertTrue(evaluation.isPositive(), "A truth and a falsehood yield an exclusive disjunction that holds.");
        this.assertExpiresWithTheFirstOperand(evaluation);
    }

    /**
     * A disjunction of two negative operands expires with the first of them, as it turns positive as soon as either
     * of them changes.
     */
    @Test
    public void testNegativeDisjunctionExpiresWithTheFirstOperand() throws Exception {
        PolicyPredicate.Evaluation evaluation = new OrTree(this.longLivedFalsehood, this.shortLivedFalsehood)
                .evaluate(Map.of());

        assertFalse(evaluation.isPositive());
        this.assertExpiresWithTheFirstOperand(evaluation);
    }

    /**
     * A disjunction that holds because of one operand alone holds as long as that operand does, as its result is
     * independent of the other one. This is the one case in which a result outlives the attribute value that expires
     * first, which is why the period of validity is derived from the evaluation rather than from the set of
     * attributes a policy requires.
     */
    @Test
    public void testPositiveDisjunctionHoldsAsLongAsItsPositiveOperand() throws Exception {
        PolicyPredicate.Evaluation evaluation = new OrTree(this.longLivedTruth, this.shortLivedFalsehood)
                .evaluate(Map.of());

        assertTrue(evaluation.isPositive());
        assertTrue(evaluation.getEndOfValidity().isAfter(this.shortExpiry.plusSeconds(1)),
                "The result holds while its positive operand does.");
    }

    /**
     * A conjunction that fails because of one operand alone fails as long as that operand does, as its result is
     * independent of the other one.
     */
    @Test
    public void testNegativeConjunctionFailsAsLongAsItsNegativeOperand() throws Exception {
        PolicyPredicate.Evaluation evaluation = new AndTree(this.longLivedFalsehood, this.shortLivedTruth)
                .evaluate(Map.of());

        assertFalse(evaluation.isPositive());
        assertTrue(evaluation.getEndOfValidity().isAfter(this.shortExpiry.plusSeconds(1)),
                "The result fails while its negative operand does.");
    }

    /**
     * A conjunction of two negative operands fails while either of them fails, as it turns positive only once both of
     * them change. Its result therefore expires with the last of them.
     */
    @Test
    public void testNegativeConjunctionExpiresWithTheLastOperand() throws Exception {
        PolicyPredicate.Evaluation evaluation = new AndTree(this.longLivedFalsehood, this.shortLivedFalsehood)
                .evaluate(Map.of());

        assertFalse(evaluation.isPositive());
        assertTrue(evaluation.getEndOfValidity().isAfter(this.shortExpiry.plusSeconds(1)),
                "The result fails while the longer-lived of its operands does.");
    }

    /**
     * A negation inverts the result of its operand and depends on the same attribute values, so that both results
     * expire together.
     */
    @Test
    public void testNegationInvertsTheResultAndKeepsTheValidity() throws Exception {
        AttributeIdentifier identifier = this.identifier("attribute");
        PolicyPredicate negation = new NotNode(this.isZero(identifier));
        PolicyAttribute<?> satisfying = this.attribute(identifier, 0L, Duration.ofSeconds(5));
        PolicyAttribute<?> violating = this.attribute(identifier, 1L, Duration.ofSeconds(5));

        PolicyPredicate.Evaluation negatedTruth = negation.evaluate(Map.of(identifier, satisfying));
        PolicyPredicate.Evaluation negatedFalsehood = negation.evaluate(Map.of(identifier, violating));

        assertFalse(negatedTruth.isPositive());
        assertEquals(satisfying.getValidUntil(), negatedTruth.getEndOfValidity());
        assertTrue(negatedFalsehood.isPositive());
        assertEquals(violating.getValidUntil(), negatedFalsehood.getEndOfValidity());
    }

    /**
     * A PDP fetches the attributes that a policy requires, so that a negation has to state those of its operand.
     */
    @Test
    public void testNegationRequiresTheAttributesOfItsOperand() {
        AttributeIdentifier identifier = this.identifier("attribute");

        assertEquals(Set.of(identifier), new NotNode(this.isZero(identifier)).getRequiredAttributeIdentifiers());
    }

    /**
     * A value that is unavailable says nothing about the system state, so that its negation must not hold. Otherwise,
     * a policy conditioned on the absence of an intrusion would be applicable while the AASP is unreachable.
     */
    @Test
    public void testNegationOfAnUnavailableAttributeDoesNotHold() {
        PolicyPredicate negation = new NotNode(this.isZero(this.identifier("attribute")));

        assertThrows(UnavailableAttributeException.class, () -> negation.evaluate(Map.of()));
        assertFalse(negation.test(Map.of()));
    }

    /**
     * A conjunction and a disjunction are exact duals, so that De Morgan's laws hold for the result and for the period
     * of validity, regardless of the operand results and of which operand expires first.
     */
    @Test
    public void testDeMorganLawsHoldForResultAndValidity() throws Exception {
        AttributeIdentifier firstIdentifier = this.identifier("first");
        AttributeIdentifier secondIdentifier = this.identifier("second");
        PolicyPredicate first = this.isZero(firstIdentifier);
        PolicyPredicate second = this.isZero(secondIdentifier);

        for (long firstValue : new long[]{0L, 1L}) {
            for (long secondValue : new long[]{0L, 1L}) {
                Map<AttributeIdentifier, PolicyAttribute<?>> attributes = Map.of(
                        firstIdentifier, this.attribute(firstIdentifier, firstValue, Duration.ofSeconds(5)),
                        secondIdentifier, this.attribute(secondIdentifier, secondValue, Duration.ofSeconds(600)));

                this.assertEquivalent(new NotNode(new AndTree(first, second)),
                        new OrTree(new NotNode(first), new NotNode(second)), attributes);
                this.assertEquivalent(new NotNode(new OrTree(first, second)),
                        new AndTree(new NotNode(first), new NotNode(second)), attributes);
            }
        }
    }

    private AttributeIdentifier identifier(String name) {
        return new AttributeIdentifier(name, InetAddress.getLoopbackAddress());
    }

    private PolicyPredicate isZero(AttributeIdentifier identifier) {
        return new UnivariateNumericPredicate<>(identifier, LongOperator.EQUAL, 0L);
    }

    private PolicyAttribute<?> attribute(AttributeIdentifier identifier, long value, Duration validity) {
        return new LongAttribute(identifier, Instant.now(), validity, value);
    }

    private void assertEquivalent(PolicyPredicate predicate, PolicyPredicate otherPredicate,
                                  Map<AttributeIdentifier, PolicyAttribute<?>> attributes) throws Exception {
        PolicyPredicate.Evaluation evaluation = predicate.evaluate(attributes);
        PolicyPredicate.Evaluation otherEvaluation = otherPredicate.evaluate(attributes);

        assertEquals(evaluation.isPositive(), otherEvaluation.isPositive());
        assertEquals(evaluation.getEndOfValidity(), otherEvaluation.getEndOfValidity());
    }

    private void assertExpiresWithTheFirstOperand(PolicyPredicate.Evaluation evaluation) {
        assertTrue(evaluation.getEndOfValidity().isBefore(this.shortExpiry.plusSeconds(1)),
                "The result must not outlive the operand that expires first.");
        assertTrue(evaluation.getEndOfValidity().isAfter(this.shortExpiry.minusSeconds(1)));
    }
}
