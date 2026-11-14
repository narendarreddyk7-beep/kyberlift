package held.lower;

import javax.crypto.Cipher;
import java.security.KeyFactory;

public class Lower {
    public Cipher cipher() throws Exception {
        return Cipher.getInstance("rsa"); // want: java-rsa-encrypt
    }

    public KeyFactory factory() throws Exception {
        return KeyFactory.getInstance("x25519"); // want: java-xdh
    }
}
