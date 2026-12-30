package h4.pq;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class Pq {
    public KeyPair keys() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair(); // want: java-pq
    }
}
