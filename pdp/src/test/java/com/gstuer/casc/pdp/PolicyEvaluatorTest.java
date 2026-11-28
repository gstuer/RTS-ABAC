package com.gstuer.casc.pdp;

import com.gstuer.casc.common.AccessDecision;
import com.gstuer.casc.common.AccessPolicy;
import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.attribute.predicate.StaticResultPredicate;
import com.gstuer.casc.common.cryptography.NoOperationAuthenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.pattern.EthernetPattern;
import com.gstuer.casc.pdp.attribute.AttributeSubscriber;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.util.MacAddress;

import java.net.InetAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how a PDP keeps the access decision of a policy current ahead of the access requests it answers.
 */
public class PolicyEvaluatorTest {
    private AccessRequestPattern pattern;
    private InetAddress nextHop;
    private AttributeSubscriber subscriber;

    @BeforeEach
    public void setUp() throws Exception {
        this.pattern = new EthernetPattern(MacAddress.getByName("00:00:00:00:00:00"),
                MacAddress.getByName("ff:ff:ff:ff:ff:ff"), EtherType.IPV4);
        this.nextHop = InetAddress.getByName("127.0.0.4");
        BlockingQueue<AccessControlMessage<?>> egress = new LinkedBlockingQueue<>();
        this.subscriber = new AttributeSubscriber(new AuthenticationClient(this.nextHop,
                new NoOperationAuthenticator(), egress), egress);
    }

    /**
     * A policy whose decision has just expired is evaluated anew instead of yielding no decision. An access request
     * arriving at that instant would otherwise be answered as if no policy matched, i.e. with the default access
     * decision, which denies the flow for its full period of validity.
     */
    @Test
    public void testExpiredDecisionIsDerivedAnew() throws Exception {
        PolicyEvaluator evaluator = new PolicyEvaluator(this.policy(Duration.ofMillis(50)), this.subscriber);
        Thread.sleep(100);

        assertTrue(evaluator.getDecision().isValid());
    }

    /**
     * An evaluation that does not extend a decision is repeated at a bounded rate rather than as fast as possible, as
     * a PDP would otherwise occupy a processor core per policy while it awaits a newer attribute value.
     */
    @Test
    public void testEvaluationsAreRepeatedAtABoundedRate() throws Exception {
        AtomicInteger evaluations = new AtomicInteger();
        PolicyEvaluator evaluator = new PolicyEvaluator(this.policy(Duration.ofMillis(100)), this.subscriber) {
            @Override
            protected void evaluate() {
                evaluations.incrementAndGet();
                super.evaluate();
            }
        };

        evaluator.startPeriodicEvaluation();
        Thread.sleep(200);
        evaluator.stopPeriodicEvaluation();

        assertTrue(evaluations.get() <= 21, "Evaluations within 200 ms: " + evaluations.get());
    }

    /**
     * The evaluation of a removed policy stops at once, although its thread awaits the expiry of a decision whose period
     * of validity may be long.
     */
    @Test
    public void testStoppedEvaluationEndsItsThread() throws Exception {
        PolicyEvaluator evaluator = new PolicyEvaluator(this.policy(Duration.ofHours(2)), this.subscriber);
        long threadsBefore = countEvaluationThreads();
        evaluator.startPeriodicEvaluation();
        Thread.sleep(100);
        assertEquals(threadsBefore + 1, countEvaluationThreads());

        evaluator.stopPeriodicEvaluation();
        Thread.sleep(200);

        assertEquals(threadsBefore, countEvaluationThreads());
    }

    private static long countEvaluationThreads() {
        return Thread.getAllStackTraces().values().stream()
                .filter(stack -> Arrays.stream(stack).anyMatch(element ->
                        element.getClassName().equals(PolicyEvaluator.class.getName())
                                && element.getMethodName().equals("run")))
                .count();
    }

    private AccessPolicy policy(Duration validity) {
        return new AccessPolicy(this.pattern, AccessDecision.Action.GRANT, this.nextHop,
                new StaticResultPredicate(true, validity));
    }
}
