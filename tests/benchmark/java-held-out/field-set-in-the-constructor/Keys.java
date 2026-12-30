package h4.ctor;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class Keys {
    private final String algorithm;

    public Keys() {
        this.algorithm = "EC";
    }

    public KeyPair generate() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(algorithm); // want: java-ec-key
        g.initialize(256);
        return g.generateKeyPair();
    }
}
