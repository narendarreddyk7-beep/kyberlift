package bench.consts;

import java.security.Signature;

public class Tokens {
    private static final String ALGORITHM = "SHA256withRSA";

    public Signature signer() throws Exception {
        return Signature.getInstance(ALGORITHM); // want: java-rsa-sign
    }
}
