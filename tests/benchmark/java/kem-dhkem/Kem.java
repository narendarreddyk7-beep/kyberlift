package h2.kem;

import javax.crypto.KEM;

public class Kem {
    public KEM kem() throws Exception {
        return KEM.getInstance("DHKEM"); // want: java-key-agreement
    }
}
