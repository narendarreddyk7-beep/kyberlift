package held.enums;

import java.security.Signature;

public enum Alg {
    RS256("SHA256withRSA"),
    ES256("SHA256withECDSA");

    private final String jcaName;

    Alg(String jcaName) {
        this.jcaName = jcaName;
    }

    public Signature signer() throws Exception {
        return Signature.getInstance(jcaName); // want: java-jca-unresolved
    }
}
