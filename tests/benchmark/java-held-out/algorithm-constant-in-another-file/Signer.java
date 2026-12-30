package h4.algs;

import java.security.PrivateKey;
import java.security.Signature;

public class Signer {
    public byte[] sign(PrivateKey key, byte[] data) throws Exception {
        Signature s = Signature.getInstance(Algorithms.SIGNATURE); // want: java-rsa-sign
        s.initSign(key);
        s.update(data);
        return s.sign();
    }
}
