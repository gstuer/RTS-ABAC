package com.gstuer.casc.common.message;

import com.gstuer.casc.common.cryptography.DigitalSignature;
import com.gstuer.casc.common.cryptography.Signer;
import com.google.common.primitives.Longs;

import java.io.Serial;
import java.net.InetAddress;
import java.security.InvalidKeyException;
import java.security.SignatureException;

/**
 * Represents the request of a policy decision point (PDP) for a complete policy exchange, which contains the point in
 * time of the request in milliseconds, so that the signature of each request is distinct.
 */
public class PolicyExchangeRequestMessage extends AccessControlMessage<Long> {
    @Serial
    private static final long serialVersionUID = 2980245171806413327L;

    public PolicyExchangeRequestMessage(InetAddress source, InetAddress destination, DigitalSignature signature, Long payload) {
        super(source, destination, signature, payload);
    }

    public PolicyExchangeRequestMessage(InetAddress destination, DigitalSignature signature, Long payload) {
        super(destination, signature, payload);
    }

    @Override
    public PolicyExchangeRequestMessage fromSource(InetAddress source) {
        return new PolicyExchangeRequestMessage(source, this.getDestination(), this.getSignature(), this.getPayload());
    }

    @Override
    public PolicyExchangeRequestMessage sign(Signer signer) throws SignatureException, InvalidKeyException {
        DigitalSignature signature = signer.sign(getSigningData());
        return new PolicyExchangeRequestMessage(this.getSource(), this.getDestination(), signature, this.getPayload());
    }

    @Override
    public byte[] getSigningData() {
        return Longs.toByteArray(this.getPayload());
    }
}
