package held.provider;

import java.security.KeyPairGenerator;

public class Provider {
    public KeyPairGenerator generator() throws Exception {
        return KeyPairGenerator.getInstance("EC", "BC"); // want: java-ec-key
    }
}
