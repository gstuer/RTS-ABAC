package com.gstuer.casc.pep.access;

import com.gstuer.casc.common.AuthenticationClient;
import com.gstuer.casc.common.cryptography.Authenticator;
import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.message.AccessDecisionMessage;
import com.gstuer.casc.common.message.AccessVerificationMessage;
import com.gstuer.casc.common.message.KeyExchangeMessage;
import com.gstuer.casc.common.message.KeyExchangeRequestMessage;
import com.gstuer.casc.common.message.PayloadExchangeMessage;
import org.pcap4j.packet.Packet;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;

public class AccessController {
    private static final int MAX_PAYLOAD_BACKLOG = 256;
    private static final int DROPPED_MESSAGE_LOG_INTERVAL = 1000;

    private final BlockingQueue<AccessControlMessage<?>> payloadEgress;
    private final BlockingQueue<Packet> packetEgress;
    private final AuthenticationClient authenticationClient;
    private final AuthorizationManager authorizationManager;
    private final AtomicLong droppedMessageCount = new AtomicLong();

    public AccessController(BlockingQueue<AccessControlMessage<?>> messageEgress,
                            BlockingQueue<AccessControlMessage<?>> payloadEgress, BlockingQueue<Packet> packetEgress,
                            InetAddress authorizationAuthority, InetAddress authorizationScope,
                            InetAddress authenticationAuthority, Authenticator<?, ?> authenticator) {
        this(messageEgress, payloadEgress, packetEgress, authorizationAuthority, authorizationScope, null, null,
                authenticationAuthority, authenticator);
    }

    public AccessController(BlockingQueue<AccessControlMessage<?>> messageEgress,
                            BlockingQueue<AccessControlMessage<?>> payloadEgress, BlockingQueue<Packet> packetEgress,
                            InetAddress authorizationAuthority, InetAddress authorizationScope,
                            InetAddress incomingVerificationAuthority, InetAddress outgoingVerificationAuthority,
                            InetAddress authenticationAuthority, Authenticator<?, ?> authenticator) {
        this(messageEgress, payloadEgress, packetEgress, authorizationAuthority, authorizationScope,
                incomingVerificationAuthority, outgoingVerificationAuthority,
                AuthorizationManager.DEFAULT_IDLE_FLOW_TIMEOUT, authenticationAuthority, authenticator);
    }

    public AccessController(BlockingQueue<AccessControlMessage<?>> messageEgress,
                            BlockingQueue<AccessControlMessage<?>> payloadEgress, BlockingQueue<Packet> packetEgress,
                            InetAddress authorizationAuthority, InetAddress authorizationScope,
                            InetAddress incomingVerificationAuthority, InetAddress outgoingVerificationAuthority,
                            Duration idleFlowTimeout, InetAddress authenticationAuthority,
                            Authenticator<?, ?> authenticator) {
        this.payloadEgress = Objects.requireNonNull(payloadEgress);
        this.packetEgress = Objects.requireNonNull(packetEgress);
        this.authenticationClient = new AuthenticationClient(authenticationAuthority, authenticator,
                Objects.requireNonNull(messageEgress));
        this.authorizationManager = new AuthorizationManager(authorizationAuthority, authorizationScope,
                incomingVerificationAuthority, outgoingVerificationAuthority, idleFlowTimeout,
                this.authenticationClient, messageEgress);
    }

    /**
     * Constructs the egress queue of the payload exchange messages. The queue is bounded, as a data frame of a
     * time-critical flow is of no use after having awaited a long backlog: a PEP dropping such a frame recovers within
     * the capacity of the receiving PEP, whereas a backlog drained at the highest possible rate would overload it.
     *
     * @return the bounded egress queue, whose {@code offer} rejects a message exceeding the bound.
     */
    public static BlockingQueue<AccessControlMessage<?>> constructPayloadEgress() {
        return new LinkedBlockingQueue<>(MAX_PAYLOAD_BACKLOG);
    }

    public void handleOutgoingRequest(Packet packet) {
        // Step 1: Check authorization for outgoing packet, which yields one message per permitted next hop
        this.authorizationManager.authorizeOutgoing(packet, messages -> this.forwardOutgoing(packet, messages));
    }

    /**
     * Gets the number of payload exchange messages dropped due to a full payload egress.
     *
     * @return the number of dropped payload exchange messages.
     */
    public long getDroppedMessageCount() {
        return this.droppedMessageCount.get();
    }

    /**
     * Stops the periodic tasks of this access controller.
     */
    public void close() {
        this.authorizationManager.close();
    }

    private void forwardOutgoing(Packet packet, List<PayloadExchangeMessage> messages) {
        if (messages.isEmpty()) {
            System.out.println("[AC] Unauthorized outgoing packet: " + packet.getHeader());
            return;
        }

        for (PayloadExchangeMessage message : messages) {
            // Step 2: Derive signature for payload exchange message
            Optional<AccessControlMessage<?>> signedMessage = this.authenticationClient.signMessage(message);

            // Step 3: Queue payload exchange message for insecure egress, or drop it if the backlog is full
            signedMessage.filter(signed -> !this.payloadEgress.offer(signed)).ifPresent(signed -> {
                long droppedMessages = this.droppedMessageCount.incrementAndGet();
                if (droppedMessages % DROPPED_MESSAGE_LOG_INTERVAL == 1) {
                    System.out.printf("[AC] Payload egress full: %d messages dropped so far.\n", droppedMessages);
                }
            });
        }
    }

    public void handleIncomingRequest(AccessControlMessage<?> accessControlMessage) {
        // Step 1: Identify type of message
        if (accessControlMessage instanceof PayloadExchangeMessage message) {
            // Step 2: Verify signature
            if (!this.authenticationClient.verifyMessage(message)) {
                return;
            }

            // Step 3: Verify access control decision, which holds the data frame of a flow awaiting its session
            // initialization, and queue the encapsulated packet for secure egress once it is authorized
            this.authorizationManager.authorizeIncoming(message, optionalPacket -> {
                if (optionalPacket.isEmpty()) {
                    System.out.println("[AC] Unauthorized incoming packet: " + message.getPayload().getHeader());
                    return;
                }
                this.packetEgress.offer(optionalPacket.get());
            });
        } else if (accessControlMessage instanceof KeyExchangeMessage message) {
            // Forward message to authentication manager for processing
            this.authenticationClient.processMessage(message);
        } else if (accessControlMessage instanceof KeyExchangeRequestMessage message) {
            // Forward message to authentication manager for processing
            this.authenticationClient.processMessage(message);
        } else if (accessControlMessage instanceof AccessDecisionMessage message) {
            // Forward message to authorization manager for processing
            this.authorizationManager.processMessage(message);
        } else if (accessControlMessage instanceof AccessVerificationMessage message) {
            // Forward message to authorization manager for processing
            this.authorizationManager.processMessage(message);
        } else {
            System.out.println("[AC] Unknown message type.");
        }
    }
}
