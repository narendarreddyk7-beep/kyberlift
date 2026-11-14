package bench.rsa;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class Signer {
    public KeyPair make() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // want: java-rsa-key
        kpg.initialize(3072);
        return kpg.generateKeyPair();
    }

    public byte[] sign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA"); // want: java-rsa-sign
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }
}
