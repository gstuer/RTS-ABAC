package com.gstuer.casc.common.ingress;

import com.gstuer.casc.common.message.AccessControlMessage;
import com.gstuer.casc.common.serialization.JsonProcessor;
import com.gstuer.casc.common.serialization.SerializationException;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.function.Consumer;

public class AccessControlMessageIngressHandler extends IngressHandler<AccessControlMessage<?>> {
    private static final int MAX_DATAGRAM_SIZE = 65535;

    private final InetAddress bindAddress;
    // A processor constructs its type adapters once, which is too expensive to be done per message. It is shared by
    // the threads handling the messages, as it holds no state that depends on a message.
    private final JsonProcessor jsonProcessor = new JsonProcessor();
    private final int port;
    private DatagramSocket socket;

    public AccessControlMessageIngressHandler(int port, Consumer<AccessControlMessage<?>> messageConsumer) {
        this(null, port, messageConsumer);
    }

    /**
     * Constructs a new ingress handler that receives at a given address. Several components thereby share a host, as
     * each of them uses an address of its own.
     *
     * @param bindAddress     the address to receive at, or {@code null} to receive at any address of the host
     * @param port            the port to receive at
     * @param messageConsumer the consumer of the received messages
     */
    public AccessControlMessageIngressHandler(InetAddress bindAddress, int port,
                                              Consumer<AccessControlMessage<?>> messageConsumer) {
        super(messageConsumer);
        this.bindAddress = bindAddress;
        this.port = port;
    }

    @Override
    public void open() {
        DatagramSocket socket;
        try {
            socket = new DatagramSocket(new InetSocketAddress(this.bindAddress, port));
            // The buffer is reused, as each datagram is copied out of it before the next one is received. An allocation
            // per datagram would occupy the garbage collector at the rate of the protected data frames.
            byte[] buffer = new byte[MAX_DATAGRAM_SIZE];
            while (!socket.isClosed()) {
                DatagramPacket datagram = new DatagramPacket(buffer, buffer.length);
                socket.receive(datagram);

                // Remove "empty" bytes from buffer to avoid deserialization issues
                datagram.setData(new DataInputStream(new ByteArrayInputStream(datagram.getData(), datagram.getOffset(), datagram.getLength())).readAllBytes());
                new Thread(() -> this.handle(datagram)).start();
            }
        } catch (IOException exception) {
            System.err.println("[Ingress ACM] Binding socket failed: " + exception.getMessage());
            throw new IllegalStateException(exception);
        } finally {
            System.err.println("[Ingress ACM] Socket closed.");
        }
    }

    @Override
    public void close() {
        this.socket.close();
    }

    protected void handle(DatagramPacket datagram) {
        // Deserialize access control message transmitted
        AccessControlMessage<?> message;
        try {
            message = this.jsonProcessor.deserialize(datagram.getData(), AccessControlMessage.class);
        } catch (SerializationException exception) {
            System.err.println("[Ingress ACM] Deserialization failed: " + exception.getMessage());
            return;
        }

        // Get sender of datagram and set sender of access control message
        InetAddress sender = datagram.getAddress();
        message = message.fromSource(sender);
        super.handle(message);
    }
}
