package bench.dyn;

import java.security.Signature;

public class Dynamic {
    // The name arrives at runtime: the right answer is "cannot tell".
    public Signature signer(String algorithm) throws Exception {
        return Signature.getInstance(algorithm); // want: java-jca-unresolved
    }
}
