package com.gstuer.casc.common.message;

import com.gstuer.casc.common.cryptography.DigitalSignature;
import com.gstuer.casc.common.cryptography.Signer;
import com.gstuer.casc.common.policy.PolicyExchange;

import java.io.Serial;
import java.net.InetAddress;
import java.security.InvalidKeyException;
import java.security.SignatureException;

/**
 * Represents a part of a policy exchange sent by a policy administration and storage point (PASP) to a policy decision
 * point (PDP), which contains policies that are newly created or modified and the identifiers of removed policies.
 */
public class PolicyExchangeMessage extends AccessControlMessage<PolicyExchange> {
    @Serial
    private static final long serialVersionUID = 7130457713220416331L;

    public PolicyExchangeMessage(InetAddress source, InetAddress destination, DigitalSignature signature, PolicyExchange payload) {
        super(source, destination, signature, payload);
    }

    public PolicyExchangeMessage(InetAddress destination, DigitalSignature signature, PolicyExchange payload) {
        super(destination, signature, payload);
    }

    @Override
    public PolicyExchangeMessage fromSource(InetAddress source) {
        return new PolicyExchangeMessage(source, this.getDestination(), this.getSignature(), this.getPayload());
    }

    @Override
    public PolicyExchangeMessage sign(Signer signer) throws SignatureException, InvalidKeyException {
        DigitalSignature signature = signer.sign(getSigningData());
        return new PolicyExchangeMessage(this.getSource(), this.getDestination(), signature, this.getPayload());
    }

    @Override
    public byte[] getSigningData() {
        return this.getPayload().getSigningData();
    }
}
