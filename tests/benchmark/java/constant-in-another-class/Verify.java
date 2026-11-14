package held.otherclass;

import java.security.Signature;

public class Verify {
    // CryptoConfig lives in another file: the honest answer is "cannot tell".
    public Signature verifier() throws Exception {
        return Signature.getInstance(CryptoConfig.SIGNATURE_ALGORITHM); // want: java-jca-unresolved
    }
}
