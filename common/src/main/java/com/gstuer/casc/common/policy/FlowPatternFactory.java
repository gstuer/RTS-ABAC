package com.gstuer.casc.common.policy;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.gstuer.casc.common.pattern.AccessRequestPattern;
import com.gstuer.casc.common.pattern.EthernetPattern;
import com.gstuer.casc.common.pattern.IpPattern;
import com.gstuer.casc.common.pattern.TcpPattern;
import com.gstuer.casc.common.pattern.TransportProtocolPattern;
import com.gstuer.casc.common.pattern.UdpPattern;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.util.MacAddress;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Objects;
import java.util.Set;

/**
 * Reads the flow pattern of a {@link PolicyDefinition policy definition}. A flow pattern is stated from the lowest to
 * the highest protocol layer, as a frame is encapsulated, whereas an {@link AccessRequestPattern} encloses the layer
 * beneath it. A flow pattern starts at an arbitrary layer, and a field that is not stated is unconstrained. A member that
 * is unknown is rejected, as a misspelled constraint would silently widen the flow a policy applies to.
 */
public final class FlowPatternFactory {
    private static final String TYPE_ETHERNET = "ethernet";
    private static final String TYPE_IP = "ipv4";
    private static final String TYPE_TCP = "tcp";
    private static final String TYPE_UDP = "udp";

    private FlowPatternFactory() {
        throw new AssertionError("No instances of this utility class allowed.");
    }

    /**
     * Reads a flow pattern.
     *
     * @param flow the JSON representation of the flow pattern
     * @return the flow pattern.
     * @throws IllegalArgumentException if the representation states no valid flow pattern
     */
    public static AccessRequestPattern createFrom(JsonObject flow) {
        return createLayer(flow, null);
    }

    private static AccessRequestPattern createLayer(JsonObject layer, AccessRequestPattern lowerLayer) {
        JsonElement type = layer.get("type");
        if (Objects.isNull(type)) {
            throw new IllegalArgumentException("A flow pattern layer states no type.");
        }
        AccessRequestPattern pattern = switch (type.getAsString()) {
            case TYPE_ETHERNET -> createEthernetLayer(layer, lowerLayer);
            case TYPE_IP -> createIpLayer(layer, lowerLayer);
            case TYPE_TCP, TYPE_UDP -> createTransportLayer(layer, lowerLayer);
            default -> throw new IllegalArgumentException("Unknown flow pattern layer: " + type.getAsString());
        };

        JsonElement enclosed = layer.get("enclosed");
        return Objects.isNull(enclosed) ? pattern : createLayer(enclosed.getAsJsonObject(), pattern);
    }

    private static AccessRequestPattern createEthernetLayer(JsonObject layer, AccessRequestPattern lowerLayer) {
        requireMembers(layer, Set.of("type", "source", "destination", "etherType", "enclosed"));
        if (Objects.nonNull(lowerLayer)) {
            throw new IllegalArgumentException("An Ethernet layer cannot be enclosed by another layer.");
        }
        return new EthernetPattern(parseMacAddress(layer.get("source")), parseMacAddress(layer.get("destination")),
                parseEtherType(layer.get("etherType")), null);
    }

    private static AccessRequestPattern createIpLayer(JsonObject layer, AccessRequestPattern lowerLayer) {
        requireMembers(layer, Set.of("type", "source", "destination", "protocol", "enclosed"));
        if (Objects.nonNull(lowerLayer) && !(lowerLayer instanceof EthernetPattern)) {
            throw new IllegalArgumentException("An IPv4 layer can only be enclosed by an Ethernet layer.");
        }
        return new IpPattern(parseAddress(layer.get("source")), parseAddress(layer.get("destination")),
                parseProtocol(layer.get("protocol")), lowerLayer);
    }

    private static AccessRequestPattern createTransportLayer(JsonObject layer, AccessRequestPattern lowerLayer) {
        requireMembers(layer, Set.of("type", "sourcePort", "destinationPort"));
        AccessRequestPattern networkLayer = lowerLayer;
        if (lowerLayer instanceof EthernetPattern) {
            // A transport layer directly above an Ethernet layer leaves the IP layer in between unconstrained
            networkLayer = new IpPattern(null, null, null, lowerLayer);
        } else if (lowerLayer instanceof TransportProtocolPattern) {
            throw new IllegalArgumentException("A transport layer cannot be enclosed by another transport layer.");
        }
        int sourcePort = parsePort(layer.get("sourcePort"));
        int destinationPort = parsePort(layer.get("destinationPort"));
        return TYPE_TCP.equals(layer.get("type").getAsString())
                ? new TcpPattern(sourcePort, destinationPort, networkLayer)
                : new UdpPattern(sourcePort, destinationPort, networkLayer);
    }

    private static void requireMembers(JsonObject object, Set<String> allowedMembers) {
        for (String member : object.keySet()) {
            if (!allowedMembers.contains(member)) {
                throw new IllegalArgumentException("Unknown member of a flow pattern layer: " + member);
            }
        }
    }

    private static MacAddress parseMacAddress(JsonElement address) {
        return Objects.isNull(address) ? null : MacAddress.getByName(address.getAsString());
    }

    private static EtherType parseEtherType(JsonElement etherType) {
        return Objects.isNull(etherType) ? null : EtherType.getInstance((short) (int) Integer.decode(etherType.getAsString()));
    }

    private static InetAddress parseAddress(JsonElement address) {
        if (Objects.isNull(address)) {
            return null;
        }
        try {
            return InetAddress.getByName(address.getAsString());
        } catch (UnknownHostException exception) {
            throw new IllegalArgumentException("No address: " + address.getAsString(), exception);
        }
    }

    private static IpNumber parseProtocol(JsonElement protocol) {
        if (Objects.isNull(protocol)) {
            return null;
        }
        return switch (protocol.getAsString()) {
            case TYPE_TCP -> IpNumber.TCP;
            case TYPE_UDP -> IpNumber.UDP;
            default -> IpNumber.getInstance((byte) (int) Integer.decode(protocol.getAsString()));
        };
    }

    private static int parsePort(JsonElement port) {
        if (Objects.isNull(port)) {
            return TransportProtocolPattern.ANY_PORT;
        }
        int portNumber = port.getAsInt();
        if (portNumber < 0 || portNumber > 65535) {
            throw new IllegalArgumentException("No port: " + portNumber);
        }
        return portNumber;
    }
}
