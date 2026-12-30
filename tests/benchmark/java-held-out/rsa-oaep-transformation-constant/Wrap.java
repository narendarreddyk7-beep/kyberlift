package h4.oaep;

import java.security.PublicKey;
import javax.crypto.Cipher;

public class Wrap {
    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    public byte[] wrap(PublicKey key, byte[] secret) throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORMATION); // want: java-rsa-encrypt
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(secret);
    }
}
