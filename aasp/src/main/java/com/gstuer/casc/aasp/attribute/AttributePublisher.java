package com.gstuer.casc.aasp.attribute;

import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.PolicyAttribute;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AttributeExchangeMessage;
import com.gstuer.casc.common.message.AttributeExchangeRequestMessage;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.stream.Collectors;

/**
 * Publishes the {@link PolicyAttribute attributes} that an attribute administration and storage point (AASP)
 * administers, and serves them to the PDPs that evaluate policies against them.
 * <p>
 * The publisher realises the attribute evaluation function of the RTS-ABAC approach: it refreshes the value of each
 * published attribute from the source of that attribute more frequently than the period for which it vouches for a
 * value. A served value therefore has a part of its period of validity left, which allows a PDP to fetch a value
 * that outlives the one it holds and to renew its access decisions before they expire. A value may thereby be
 * outdated within its period of validity, so that this period bounds the time a change of the source takes to
 * become effective.
 */
public class AttributePublisher {
    private final ConcurrentMap<AttributeIdentifier, PolicyAttribute<?>> attributes;
    private final ConcurrentMap<AttributeIdentifier, AttributeUpdater> updaters;
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> messageEgress;

    public AttributePublisher(AuthenticationClient authenticationClient, BlockingQueue<AccessControlMessage<?>> messageEgress) {
        this.attributes = new ConcurrentHashMap<>();
        this.updaters = new ConcurrentHashMap<>();
        this.authenticationClient = Objects.requireNonNull(authenticationClient);
        this.messageEgress = Objects.requireNonNull(messageEgress);
    }

    /**
     * Publishes an attribute, whose value is refreshed periodically from now on.
     *
     * @param attribute     the attribute to be published, whose value supplier reads the source of the attribute
     * @param refreshPeriod the period at which the value is refreshed
     * @param <T>           the type of the attribute value
     */
    public <T> void publish(PolicyAttribute<T> attribute, Duration refreshPeriod) {
        if (!attribute.hasValueSupplier()) {
            throw new IllegalArgumentException("Cannot publish attribute without value supplier.");
        }
        this.attributes.put(attribute.getIdentifier(), attribute.constructSnapshot());

        // Create and start updater thread for published attribute
        AttributeUpdater updater = new AttributeUpdater(attribute, refreshPeriod);
        this.updaters.put(attribute.getIdentifier(), updater);
        new Thread(updater).start();
    }

    public void unpublish(PolicyAttribute<?> attribute) {
        this.unpublish(attribute.getIdentifier());
    }

    public void unpublish(AttributeIdentifier identifier) {
        this.attributes.remove(identifier);
        AttributeUpdater updater = this.updaters.get(identifier);
        if (Objects.nonNull(updater)) {
            updater.stop();
            this.updaters.remove(identifier);
        }
    }

    public PolicyAttribute<?> get(AttributeIdentifier identifier) {
        return this.attributes.get(identifier);
    }

    public void processVerifiedMessage(AttributeExchangeRequestMessage message) {
        Set<AttributeIdentifier> identifiers = message.getPayload();
        Set<PolicyAttribute<?>> attributes = identifiers.parallelStream()
                .map(this::get)
                .filter(Objects::nonNull)
                .filter(PolicyAttribute::isValid)
                .collect(Collectors.toSet());
        AttributeExchangeMessage exchangeMessage = new AttributeExchangeMessage(message.getSource(), null, attributes);
        Optional<AccessControlMessage<?>> signedMessage = this.authenticationClient.signMessage(exchangeMessage);
        if (signedMessage.isEmpty()) {
            System.err.printf("[AASP] Attribute resolution for %s could not be signed.\n",
                    message.getSource().getHostAddress());
            return;
        }
        this.messageEgress.offer(signedMessage.get());
        System.out.printf("[AASP] %d of %d requested attributes served to %s.\n", attributes.size(),
                identifiers.size(), message.getSource().getHostAddress());
    }

    private final class AttributeUpdater implements Runnable {
        private final PolicyAttribute<?> attribute;
        private final Duration refreshPeriod;
        private volatile boolean isRunning = true;

        private AttributeUpdater(PolicyAttribute<?> attribute, Duration refreshPeriod) {
            this.attribute = Objects.requireNonNull(attribute);
            this.refreshPeriod = Objects.requireNonNull(refreshPeriod);
        }

        @Override
        public void run() {
            while (isRunning) {
                try {
                    Thread.sleep(this.refreshPeriod.toMillis());
                } catch (InterruptedException exception) {
                    this.isRunning = false;
                    break;
                }

                if (!this.isRunning) {
                    break;
                }

                try {
                    attribute.update();
                    AttributePublisher.this.attributes.put(attribute.getIdentifier(), attribute.constructSnapshot());
                } catch (RuntimeException exception) {
                    // A value that is momentarily unavailable, e.g. because its source cannot be read, must not
                    // end the refresh of the attribute: the served value expires instead, so that no PDP evaluates
                    // a policy against a value this AASP no longer vouches for, and the next refresh retries.
                    System.err.printf("[AASP] Refresh of attribute \"%s\" failed: %s\n",
                            attribute.getIdentifier().getName(), exception.getMessage());
                }
            }
        }

        /**
         * Stops this updater safely, i.e., without interrupting it but by stopping the execution after the next sleep
         * period.
         */
        public void stop() {
            this.isRunning = false;
        }
    }
}
