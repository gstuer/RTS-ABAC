package com.gstuer.casc.common.message;

import com.gstuer.casc.common.cryptography.DigitalSignature;
import com.gstuer.casc.common.cryptography.Signer;
import com.gstuer.casc.common.AccessDecision;
import com.google.common.primitives.Bytes;
import com.gstuer.casc.common.pattern.AccessRequestPattern;

import java.io.Serial;
import java.net.InetAddress;
import java.security.InvalidKeyException;
import java.security.SignatureException;
import java.util.List;
import java.util.Objects;

/**
 * Represents a session initialization sent by a policy decision point (PDP) to a policy enforcement point (PEP). The
 * payload contains the access decisions of all policies whose flow pattern matches the access request pattern of the
 * preceding access request, as a PEP resolves the conflicts between them itself. The message states that pattern, as
 * a decision of a general flow pattern also matches other flows, whose policies a session initialization for this
 * access request does not state.
 */
public class AccessDecisionMessage extends AccessControlMessage<List<AccessDecision>> {
    @Serial
    private static final long serialVersionUID = 5920009290786282627L;

    private final AccessRequestPattern requestPattern;

    public AccessDecisionMessage(InetAddress source, InetAddress destination, DigitalSignature signature,
                                 AccessRequestPattern requestPattern, List<AccessDecision> payload) {
        super(source, destination, signature, payload);
        this.requestPattern = Objects.requireNonNull(requestPattern);
    }

    public AccessDecisionMessage(InetAddress destination, DigitalSignature signature,
                                 AccessRequestPattern requestPattern, List<AccessDecision> payload) {
        super(destination, signature, payload);
        this.requestPattern = Objects.requireNonNull(requestPattern);
    }

    /**
     * Gets the access request pattern of the access request this session initialization answers.
     *
     * @return the access request pattern of the answered access request.
     */
    public AccessRequestPattern getRequestPattern() {
        return this.requestPattern;
    }

    @Override
    public AccessDecisionMessage fromSource(InetAddress source) {
        return new AccessDecisionMessage(source, this.getDestination(), this.getSignature(), this.requestPattern,
                this.getPayload());
    }

    @Override
    public AccessDecisionMessage sign(Signer signer) throws SignatureException, InvalidKeyException {
        DigitalSignature signature = signer.sign(getSigningData());
        return new AccessDecisionMessage(this.getSource(), this.getDestination(), signature, this.requestPattern,
                this.getPayload());
    }

    @Override
    public byte[] getSigningData() {
        // The decisions are signed in the order in which they are transmitted.
        byte[] signingData = this.requestPattern.getSigningData();
        for (AccessDecision decision : this.getPayload()) {
            signingData = Bytes.concat(signingData, decision.getSigningData());
        }
        return signingData;
    }
}
