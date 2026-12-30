package h2.field;

import java.security.Signature;

public class Sig {
    private final String algorithm = "SHA512withRSA";

    public Signature signer() throws Exception {
        return Signature.getInstance(this.algorithm); // want: java-rsa-sign
    }
}
