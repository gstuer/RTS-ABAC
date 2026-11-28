package com.gstuer.casc.pdp.attribute;

import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.attribute.AttributeIdentifier;
import com.gstuer.casc.common.attribute.PolicyAttribute;
import com.gstuer.casc.common.concurrency.exception.RequestTimeoutException;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AttributeExchangeMessage;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;

/**
 * Fetches the {@link PolicyAttribute attributes} that the policies of a policy decision point (PDP) require from the
 * AASPs that publish them, and holds each value for the period of validity the publishing AASP vouches for.
 * <p>
 * A subscribed attribute is requested again ahead of the expiry of its value, so that the PDP evaluates its policies
 * against a value an AASP currently vouches for rather than fetching attributes on the critical path of an access
 * request. As an AASP refreshes a value more frequently than it vouches for it, the fetched value outlives the held
 * one, and the PDP renews its access decisions before they expire. A value whose period of validity has elapsed is
 * discarded, which makes the policies requiring it non-applicable until a current value arrives.
 */
public class AttributeSubscriber {
    private final ConcurrentMap<AttributeIdentifier, RequestablePolicyAttribute> attributeRequests;
    private final ConcurrentMap<AttributeIdentifier, PolicyAttribute<?>> attributes;
    private final ConcurrentMap<AttributeIdentifier, AttributeUpdater> updaters;
    private final AuthenticationClient authenticationClient;
    private final BlockingQueue<AccessControlMessage<?>> messageEgress;

    public AttributeSubscriber(AuthenticationClient authenticationClient, BlockingQueue<AccessControlMessage<?>> messageEgress) {
        this.attributeRequests = new ConcurrentHashMap<>();
        this.attributes = new ConcurrentHashMap<>();
        this.updaters = new ConcurrentHashMap<>();
        this.authenticationClient = Objects.requireNonNull(authenticationClient);
        this.messageEgress = Objects.requireNonNull(messageEgress);
    }

    public <T> void subscribe(AttributeIdentifier identifier) {
        if (this.updaters.get(identifier) != null) {
            // Attribute already subscribed.
            return;
        }

        // Create and start updater thread for published attribute
        AttributeUpdater updater = new AttributeUpdater(identifier);
        this.updaters.put(identifier, updater);
        new Thread(updater).start();
    }

    /**
     * Gets the attributes this subscriber currently fetches.
     *
     * @return the identifiers of the subscribed attributes.
     */
    public Set<AttributeIdentifier> getSubscribedAttributes() {
        return Set.copyOf(this.updaters.keySet());
    }

    /**
     * Checks whether this subscriber currently fetches an attribute.
     *
     * @param identifier the identifier of the attribute
     * @return {@code true} if the attribute is subscribed, {@code false} otherwise.
     */
    public boolean isSubscribed(AttributeIdentifier identifier) {
        return this.updaters.containsKey(identifier);
    }

    public void unsubscribe(PolicyAttribute<?> attribute) {
        this.unsubscribe(attribute.getIdentifier());
    }

    public void unsubscribe(AttributeIdentifier identifier) {
        AttributeUpdater updater = this.updaters.get(identifier);
        if (Objects.nonNull(updater)) {
            updater.stop();
            this.updaters.remove(identifier);
        }
        this.attributeRequests.remove(identifier);
        this.attributes.remove(identifier);
    }

    public PolicyAttribute<?> get(AttributeIdentifier identifier) {
        PolicyAttribute<?> attribute = this.attributes.get(identifier);
        if (Objects.nonNull(attribute) && attribute.isValid()) {
            return attribute;
        }
        this.attributes.remove(identifier);
        return null;
    }

    public Map<AttributeIdentifier, PolicyAttribute<?>> get(Iterable<AttributeIdentifier> identifiers) {
        Map<AttributeIdentifier, PolicyAttribute<?>> attributes = new HashMap<>();
        for (AttributeIdentifier identifier : identifiers) {
            attributes.put(identifier, this.get(identifier));
        }
        return attributes;
    }

    public void processVerifiedMessage(AttributeExchangeMessage message) {
        Set<PolicyAttribute<?>> attributes = message.getPayload();
        for (PolicyAttribute<?> attribute : attributes) {
            AttributeIdentifier identifier = attribute.getIdentifier();
            if (!attribute.isValid()) {
                // An attribute value whose period of validity does not include the current instant is of no use, as
                // no AASP vouches for it at this point in time.
                System.out.printf("[AM] Attribute \"%s\" discarded: valid from %s until %s.\n",
                        identifier.getName(), attribute.getValidFrom(), attribute.getValidUntil());
                continue;
            }

            // Get attribute request for valid attribute
            RequestablePolicyAttribute request = this.attributeRequests.get(identifier);
            if (Objects.isNull(request)) {
                System.out.printf("[AM] Attribute \"%s\" discarded: no request is pending for it.\n",
                        identifier.getName());
                continue;
            }

            // Check if request was fulfilled by correct provider
            // Note: Source of message is correct, i.e., was verified prior to this check.
            if (!request.getIdentifier().getProvider().equals(message.getSource())) {
                System.out.printf("[AM] Attribute \"%s\" discarded: %s is not its provider.\n",
                        identifier.getName(), message.getSource().getHostAddress());
                continue;
            }

            // If request exists, fulfill request and remove request from request stack. A response received out of
            // order must not replace a value that outlives it, as the access decisions derived from it would regress.
            PolicyAttribute<?> heldAttribute = this.attributes.merge(identifier, attribute, (held, received) ->
                    held.getValidUntil().isAfter(received.getValidUntil()) ? held : received);
            request.set(heldAttribute);
        }
    }

    private final class AttributeUpdater implements Runnable {
        // Exceeds the time the access decisions derived from a value are renewed before their expiry, and allows for
        // all retries of an attribute request before the held value expires.
        private final static Duration FETCH_MARGIN = Duration.ofSeconds(1);
        private final static Duration RETRY_PAUSE = Duration.ofSeconds(1);
        private final AttributeIdentifier identifier;
        private volatile boolean isRunning = true;

        private AttributeUpdater(AttributeIdentifier identifier) {
            this.identifier = Objects.requireNonNull(identifier);
        }

        @Override
        public void run() {
            while (isRunning) {
                RequestablePolicyAttribute requestableAttribute = AttributeSubscriber.this.attributeRequests.computeIfAbsent(identifier,
                        key -> new RequestablePolicyAttribute(AttributeSubscriber.this.messageEgress, AttributeSubscriber.this.authenticationClient.getSigner(), key));
                PolicyAttribute<?> attribute;
                try {
                    attribute = requestableAttribute.get();
                } catch (RequestTimeoutException timeoutException) {
                    // Remove existing attribute if not valid anymore
                    attribute = AttributeSubscriber.this.attributes.get(identifier);
                    if (Objects.nonNull(attribute) && !attribute.isValid()) {
                        AttributeSubscriber.this.attributes.remove(identifier);
                    }

                    // Attribute was not fetchable from provider within three request message periods -> Wait until retry.
                    try {
                        Thread.sleep(RETRY_PAUSE.toMillis());
                        continue;
                    } catch (InterruptedException interruptedException) {
                        this.isRunning = false;
                        break;
                    }
                }

                // Check how long attribute is valid and re-request ahead of its end of validity. An attribute of a
                // short period of validity is re-requested halfway, as a refreshed value retains at least half of it.
                Instant now = Instant.now();
                long millisecondsLeft = now.until(attribute.getValidUntil(), TimeUnit.MILLISECONDS.toChronoUnit());
                long fetchMargin = Math.min(FETCH_MARGIN.toMillis(), attribute.getValidityDuration().toMillis() / 2);
                if (millisecondsLeft <= fetchMargin) {
                    // Update value of attribute by requesting it from provider in next loop iteration
                    requestableAttribute.set(null);
                    continue;
                } else {
                    // Sleep until the value is due, and keep the current value for the evaluations in the meantime
                    try {
                        Thread.sleep(millisecondsLeft - fetchMargin);
                        continue;
                    } catch (InterruptedException exception) {
                        this.isRunning = false;
                        break;
                    }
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
