package com.gstuer.casc.common.pattern;

import com.google.common.primitives.Bytes;
import com.google.common.primitives.Shorts;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.util.MacAddress;

import java.util.Objects;

public class EthernetPattern extends AccessRequestPattern {
    private final MacAddress source;
    private final MacAddress destination;
    private final EtherType etherType;

    public EthernetPattern(MacAddress sourceAddress, MacAddress destinationAddress, EtherType etherType) {
        this(sourceAddress, destinationAddress, etherType, null);
    }

    public EthernetPattern(MacAddress sourceAddress, MacAddress destinationAddress, EtherType etherType, AccessRequestPattern enclosedPattern) {
        super(enclosedPattern);
        this.source = sourceAddress;
        this.destination = destinationAddress;
        this.etherType = etherType;
    }

    public MacAddress getSource() {
        return this.source;
    }

    public MacAddress getDestination() {
        return this.destination;
    }

    public EtherType getEtherType() {
        return this.etherType;
    }

    @Override
    public boolean equals(Object object) {
        if (this == object) {
            return true;
        }
        if (object == null || getClass() != object.getClass()) {
            return false;
        }
        if (!super.equals(object)) {
            return false;
        }
        EthernetPattern that = (EthernetPattern) object;
        return Objects.equals(this.source, that.source) && Objects.equals(this.destination, that.destination)
                && Objects.equals(this.getEtherTypeValue(), that.getEtherTypeValue());
    }

    @Override
    public boolean equalsIsolated(Object object) {
        if (this == object) {
            return true;
        }
        if (object == null || getClass() != object.getClass()) {
            return false;
        }
        EthernetPattern that = (EthernetPattern) object;
        return Objects.equals(this.source, that.source) && Objects.equals(this.destination, that.destination)
                && Objects.equals(this.getEtherTypeValue(), that.getEtherTypeValue());
    }

    @Override
    public boolean containsIsolated(AccessRequestPattern pattern) {
        if (this == pattern) {
            return true;
        }
        if (pattern == null || getClass() != pattern.getClass()) {
            return false;
        }
        EthernetPattern that = (EthernetPattern) pattern;
        return isConstraintFulfilled(that.source, this.source) && isConstraintFulfilled(that.destination, this.destination)
                && isConstraintFulfilled(that.getEtherTypeValue(), this.getEtherTypeValue());
    }

    private Short getEtherTypeValue() {
        return Objects.isNull(this.etherType) ? null : this.etherType.value();
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), source, destination, this.getEtherTypeValue());
    }

    @Override
    public byte[] getSigningData() {
        // The signing data covers the enclosed pattern as well, so that every pattern of a flow pattern chain
        // contributes to the signature of an access decision.
        return Bytes.concat(encodeConstraint(Objects.isNull(source) ? null : source.getAddress()),
                encodeConstraint(Objects.isNull(destination) ? null : destination.getAddress()),
                encodeConstraint(Objects.isNull(etherType) ? null : Shorts.toByteArray(etherType.value())),
                super.getSigningData());
    }
}
