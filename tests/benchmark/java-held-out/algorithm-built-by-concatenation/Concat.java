package held.concat;

import java.security.Signature;

public class Concat {
    public Signature signer() throws Exception {
        return Signature.getInstance("SHA256" + "withRSA"); // want: java-rsa-sign
    }
}
