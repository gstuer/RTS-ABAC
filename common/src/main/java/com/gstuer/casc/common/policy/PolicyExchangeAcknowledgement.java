package com.gstuer.casc.common.policy;

import com.google.common.primitives.Bytes;
import com.google.common.primitives.Ints;
import com.google.common.primitives.Longs;
import com.gstuer.casc.common.cryptography.Signable;

/**
 * Represents the acknowledgement of a part of a policy exchange.
 *
 * @param exchange the number of the policy exchange
 * @param part     the index of the acknowledged part
 */
public record PolicyExchangeAcknowledgement(long exchange, int part) implements Signable {
    @Override
    public byte[] getSigningData() {
        return Bytes.concat(Longs.toByteArray(this.exchange), Ints.toByteArray(this.part));
    }
}
