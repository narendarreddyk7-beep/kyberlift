package held.bcpqc;

import java.security.KeyPairGenerator;

public class Pqc {
    public KeyPairGenerator generator() throws Exception {
        return KeyPairGenerator.getInstance("Dilithium", "BCPQC"); // want: java-pq
    }
}
