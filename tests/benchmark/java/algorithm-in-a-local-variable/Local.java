package held.local;

import java.security.KeyPairGenerator;

public class Local {
    public KeyPairGenerator generator() throws Exception {
        String algorithm = "RSA";
        return KeyPairGenerator.getInstance(algorithm); // want: java-rsa-key
    }
}
