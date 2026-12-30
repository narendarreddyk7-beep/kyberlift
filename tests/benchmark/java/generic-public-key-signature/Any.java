package h2.generic;

import java.security.Signature;

public class Any {
    // "SHA256withECDSA" vs "SHA256withRSA" is decided by a switch on the key type.
    public Signature signer(String keyAlgorithm) throws Exception {
        switch (keyAlgorithm) {
            case "EC":
                return Signature.getInstance("SHA256withECDSA"); // want: java-ecdsa-sign
            default:
                return Signature.getInstance("SHA256withRSA"); // want: java-rsa-sign
        }
    }
}
