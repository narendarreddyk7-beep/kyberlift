package bench.ec;

import java.security.*;

public class Ec {
    public byte[] sign(PrivateKey key, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA384withECDSA"); // want: java-ecdsa-sign
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    public KeyPair make() throws Exception {
        return KeyPairGenerator.getInstance("EC").generateKeyPair(); // want: java-ec-key
    }
}
