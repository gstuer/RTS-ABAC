package com.gstuer.casc.common.ingress;

import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.KeyExchangeRequestMessage;
import com.gstuer.casc.common.serialization.JsonProcessor;
import org.junit.jupiter.api.Test;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the reception of access control messages. The handler receives into one buffer, which must not affect the
 * messages handled concurrently, also if a long message is followed by a shorter one.
 */
public class AccessControlMessageIngressHandlerTest {
    private static final long TIMEOUT_SECONDS = 5;

    /**
     * The threads handling the messages share one JSON processor, which must not mix up messages that are handled
     * concurrently.
     */
    @Test
    public void testConcurrentlyHandledMessagesAreReceivedIntact() throws Exception {
        InetAddress host = InetAddress.getLoopbackAddress();
        int port;
        try (DatagramSocket probe = new DatagramSocket(0)) {
            port = probe.getLocalPort();
        }
        BlockingQueue<AccessControlMessage<?>> received = new LinkedBlockingQueue<>();
        Thread handler = new Thread(new AccessControlMessageIngressHandler(port, received::offer)::open);
        handler.setDaemon(true);
        handler.start();
        Thread.sleep(200);

        JsonProcessor jsonProcessor = new JsonProcessor();
        Set<Object> payloads = new java.util.HashSet<>();
        try (DatagramSocket sender = new DatagramSocket()) {
            for (int index = 0; index < 200; index++) {
                String payload = "algorithm-" + index;
                payloads.add(payload);
                byte[] data = jsonProcessor.serialize(new KeyExchangeRequestMessage(host, null, payload));
                sender.send(new DatagramPacket(data, data.length, host, port));
                Thread.sleep(1);
            }
        }

        Set<Object> receivedPayloads = new java.util.HashSet<>();
        for (int index = 0; index < payloads.size(); index++) {
            receivedPayloads.add(received.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS).getPayload());
        }
        assertEquals(payloads, receivedPayloads);
    }

    @Test
    public void testMessagesOfDifferentLengthsAreReceivedIntact() throws Exception {
        InetAddress host = InetAddress.getLoopbackAddress();
        int port;
        try (DatagramSocket probe = new DatagramSocket(0)) {
            port = probe.getLocalPort();
        }
        BlockingQueue<AccessControlMessage<?>> received = new LinkedBlockingQueue<>();
        Thread handler = new Thread(new AccessControlMessageIngressHandler(port, received::offer)::open);
        handler.setDaemon(true);
        handler.start();
        Thread.sleep(200);

        JsonProcessor jsonProcessor = new JsonProcessor();
        List<String> payloads = List.of("a".repeat(1000), "b".repeat(10), "c".repeat(500), "d");
        try (DatagramSocket sender = new DatagramSocket()) {
            for (String payload : payloads) {
                byte[] data = jsonProcessor.serialize(new KeyExchangeRequestMessage(host, null, payload));
                sender.send(new DatagramPacket(data, data.length, host, port));
            }
        }

        // The messages are handled by several threads, so that their order is not defined
        Set<Object> receivedPayloads = new java.util.HashSet<>();
        for (int index = 0; index < payloads.size(); index++) {
            AccessControlMessage<?> message = received.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            receivedPayloads.add(message.getPayload());
        }
        assertEquals(payloads.stream().collect(Collectors.toSet()), receivedPayloads);
    }

    /**
     * The messages are handled by reused threads rather than by a new thread per message: sent one by one, 500
     * messages need only a few threads.
     */
    @Test
    public void testHandlingThreadsAreReused() throws Exception {
        InetAddress host = InetAddress.getLoopbackAddress();
        int port;
        try (DatagramSocket probe = new DatagramSocket(0)) {
            port = probe.getLocalPort();
        }
        BlockingQueue<AccessControlMessage<?>> received = new LinkedBlockingQueue<>();
        Set<Thread> handlingThreads = java.util.concurrent.ConcurrentHashMap.newKeySet();
        Thread handler = new Thread(new AccessControlMessageIngressHandler(port, message -> {
            handlingThreads.add(Thread.currentThread());
            received.offer(message);
        })::open);
        handler.setDaemon(true);
        handler.start();
        Thread.sleep(200);

        JsonProcessor jsonProcessor = new JsonProcessor();
        int messages = 500;
        try (DatagramSocket sender = new DatagramSocket()) {
            for (int index = 0; index < messages; index++) {
                byte[] data = jsonProcessor.serialize(new KeyExchangeRequestMessage(host, null, "algorithm-" + index));
                sender.send(new DatagramPacket(data, data.length, host, port));
                Thread.sleep(1);
            }
        }

        for (int index = 0; index < messages; index++) {
            received.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        }
        assertTrue(handlingThreads.size() <= 50, "Handled by " + handlingThreads.size() + " threads");
    }

    /**
     * A message whose handling waits for a later message, e.g. for the key exchange message of its sender, must not
     * keep that later message from being handled.
     */
    @Test
    public void testWaitingMessagesDoNotBlockLaterMessages() throws Exception {
        InetAddress host = InetAddress.getLoopbackAddress();
        int port;
        try (DatagramSocket probe = new DatagramSocket(0)) {
            port = probe.getLocalPort();
        }
        int waiting = 20;
        CountDownLatch key = new CountDownLatch(1);
        CountDownLatch handled = new CountDownLatch(waiting);
        AtomicInteger timedOut = new AtomicInteger();
        Thread handler = new Thread(new AccessControlMessageIngressHandler(port, message -> {
            if ("key".equals(message.getPayload())) {
                key.countDown();
                return;
            }
            try {
                if (!key.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                    timedOut.incrementAndGet();
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
            handled.countDown();
        })::open);
        handler.setDaemon(true);
        handler.start();
        Thread.sleep(200);

        JsonProcessor jsonProcessor = new JsonProcessor();
        try (DatagramSocket sender = new DatagramSocket()) {
            for (int index = 0; index <= waiting; index++) {
                String payload = index < waiting ? "waiting-" + index : "key";
                byte[] data = jsonProcessor.serialize(new KeyExchangeRequestMessage(host, null, payload));
                sender.send(new DatagramPacket(data, data.length, host, port));
            }
        }

        assertTrue(handled.await(2, TimeUnit.SECONDS), "Waiting messages not handled within 2 s");
        assertEquals(0, timedOut.get());
    }

    /**
     * Closing the handler ends its reception: open() returns without an exception, and the port is free again.
     */
    @Test
    public void testCloseEndsReception() throws Exception {
        int port;
        try (DatagramSocket probe = new DatagramSocket(0)) {
            port = probe.getLocalPort();
        }
        AccessControlMessageIngressHandler handler = new AccessControlMessageIngressHandler(port, message -> {
        });
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread receiver = new Thread(() -> {
            try {
                handler.open();
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        receiver.setDaemon(true);
        receiver.start();
        Thread.sleep(200);

        handler.close();
        receiver.join(TimeUnit.SECONDS.toMillis(TIMEOUT_SECONDS));
        assertFalse(receiver.isAlive());
        assertNull(failure.get());
        try (DatagramSocket rebound = new DatagramSocket(port)) {
            assertTrue(rebound.isBound());
        }
    }

    /**
     * A handler that was never opened can be closed.
     */
    @Test
    public void testCloseWithoutOpen() {
        new AccessControlMessageIngressHandler(0, message -> {
        }).close();
    }
}
