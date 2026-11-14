package held.ternary;

import java.security.KeyPairGenerator;

public class Choice {
    public KeyPairGenerator generator(boolean legacy) throws Exception {
        return KeyPairGenerator.getInstance(legacy ? "RSA" : "EC"); // want: java-rsa-key, java-ec-key
    }
}
