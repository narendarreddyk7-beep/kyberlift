package held.enums;

import java.security.Signature;

public enum Alg {
    RS256("SHA256withRSA"), // want: java-rsa-sign
    ES256("SHA256withECDSA"); // want: java-ecdsa-sign

    private final String jcaName;

    Alg(String jcaName) {
        this.jcaName = jcaName;
    }

    public Signature signer() throws Exception {
        return Signature.getInstance(jcaName); // want: java-jca-unresolved
    }
}
