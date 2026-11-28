package com.gstuer.casc.aasp.attribute;

import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.LongAttribute;
import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.cryptography.NoOperationAuthenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.stream.LongStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class AttributePublisherTest {
    /**
     * A value is refreshed at its refresh period rather than once per period of validity, as an AASP refreshes a value
     * more frequently than it vouches for it.
     */
    @Test
    public void testValueIsRefreshedAtItsRefreshPeriod() throws UnknownHostException, InterruptedException {
        // Test Setup
        Duration refreshPeriod = Duration.ofMillis(50);
        InetAddress address = InetAddress.getByName("127.0.0.1");
        BlockingQueue<AccessControlMessage<?>> messageEgress = new LinkedBlockingQueue<>();
        AuthenticationClient authenticationClient = new AuthenticationClient(address, new NoOperationAuthenticator(), messageEgress);
        AttributePublisher publisher = new AttributePublisher(authenticationClient, messageEgress);
        InetAddress provider = InetAddress.getByName("127.0.0.1");
        Iterator<Long> longIterator = LongStream.iterate(0, i -> i + 1).iterator();
        LongAttribute attribute = new LongAttribute(new AttributeIdentifier("ID", provider),
                Instant.now(), Duration.ofSeconds(60), longIterator::next);

        // Test Execution
        assertEquals(0L, attribute.getValue());
        publisher.publish(attribute, refreshPeriod);
        assertEquals(0L, attribute.getValue());
        Thread.sleep(5 * refreshPeriod.toMillis() + refreshPeriod.toMillis() / 2);
        long refreshes = attribute.getValue();
        assertTrue(refreshes >= 4 && refreshes <= 5, "Refreshes within 5.5 periods: " + refreshes);
        publisher.unpublish(attribute);
    }

    @Test
    public void testUnpublish() throws UnknownHostException, InterruptedException {
        // Test Setup
        Duration refreshPeriod = Duration.ofMillis(50);
        InetAddress address = InetAddress.getByName("127.0.0.1");
        BlockingQueue<AccessControlMessage<?>> messageEgress = new LinkedBlockingQueue<>();
        AuthenticationClient authenticationClient = new AuthenticationClient(address, new NoOperationAuthenticator(), messageEgress);
        AttributePublisher publisher = new AttributePublisher(authenticationClient, messageEgress);
        InetAddress provider = InetAddress.getByName("127.0.0.1");
        Iterator<Long> longIterator = LongStream.iterate(0, i -> i + 1).iterator();
        LongAttribute attribute = new LongAttribute(new AttributeIdentifier("ID", provider),
                Instant.now(), Duration.ofSeconds(60), longIterator::next);

        // Test Execution
        publisher.publish(attribute, refreshPeriod);
        assertEquals(0L, attribute.getValue());
        Thread.sleep(refreshPeriod.toMillis() + refreshPeriod.toMillis() / 2);
        assertEquals(1L, attribute.getValue());
        publisher.unpublish(attribute);
        Thread.sleep(2 * refreshPeriod.toMillis());
        assertEquals(1L, attribute.getValue());
    }
}
