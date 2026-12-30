package h2.nested;

import java.security.KeyPairGenerator;

public class Both {
    static class Config {
        static final String KEYS = "EC";
    }

    public KeyPairGenerator generator() throws Exception {
        return KeyPairGenerator.getInstance(Config.KEYS); // want: java-ec-key
    }
}
