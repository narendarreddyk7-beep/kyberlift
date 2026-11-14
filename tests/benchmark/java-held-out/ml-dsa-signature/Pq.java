package h2.mldsa;

import java.security.Signature;

public class Pq {
    public Signature signer() throws Exception {
        return Signature.getInstance("ML-DSA-87"); // want: java-pq
    }
}
