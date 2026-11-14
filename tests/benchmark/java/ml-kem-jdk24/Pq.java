package bench.pq;

import java.security.KeyPairGenerator;
import javax.crypto.KEM;

public class Pq {
    public Object keys() throws Exception {
        return KeyPairGenerator.getInstance("ML-KEM-768"); // want: java-pq
    }

    public KEM kem() throws Exception {
        return KEM.getInstance("ML-KEM"); // want: java-pq
    }
}
