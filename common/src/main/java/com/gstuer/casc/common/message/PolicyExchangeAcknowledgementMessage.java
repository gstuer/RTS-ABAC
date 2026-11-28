package com.gstuer.casc.common.message;

import com.gstuer.casc.common.cryptography.DigitalSignature;
import com.gstuer.casc.common.cryptography.Signer;
import com.gstuer.casc.common.policy.PolicyExchangeAcknowledgement;

import java.io.Serial;
import java.net.InetAddress;
import java.security.InvalidKeyException;
import java.security.SignatureException;

/**
 * Represents the acknowledgement of a part of a policy exchange by a policy decision point (PDP). A policy exchange is
 * transmitted over an unreliable transport, whereas a PDP must not miss a change of a policy.
 */
public class PolicyExchangeAcknowledgementMessage extends AccessControlMessage<PolicyExchangeAcknowledgement> {
    @Serial
    private static final long serialVersionUID = 4462198035671120947L;

    public PolicyExchangeAcknowledgementMessage(InetAddress source, InetAddress destination, DigitalSignature signature, PolicyExchangeAcknowledgement payload) {
        super(source, destination, signature, payload);
    }

    public PolicyExchangeAcknowledgementMessage(InetAddress destination, DigitalSignature signature, PolicyExchangeAcknowledgement payload) {
        super(destination, signature, payload);
    }

    @Override
    public PolicyExchangeAcknowledgementMessage fromSource(InetAddress source) {
        return new PolicyExchangeAcknowledgementMessage(source, this.getDestination(), this.getSignature(), this.getPayload());
    }

    @Override
    public PolicyExchangeAcknowledgementMessage sign(Signer signer) throws SignatureException, InvalidKeyException {
        DigitalSignature signature = signer.sign(getSigningData());
        return new PolicyExchangeAcknowledgementMessage(this.getSource(), this.getDestination(), signature, this.getPayload());
    }

    @Override
    public byte[] getSigningData() {
        return this.getPayload().getSigningData();
    }
}
