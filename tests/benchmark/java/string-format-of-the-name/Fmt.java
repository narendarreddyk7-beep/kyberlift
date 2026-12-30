package h2.fmt;

import java.security.Signature;

public class Fmt {
    public Signature signer(int bits) throws Exception {
        return Signature.getInstance(String.format("SHA%dwithECDSA", bits)); // want: java-jca-unresolved
    }
}
