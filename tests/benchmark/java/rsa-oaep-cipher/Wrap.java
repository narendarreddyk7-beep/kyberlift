package bench.wrap;

import javax.crypto.Cipher;
import java.security.PublicKey;

public class Wrap {
    public byte[] wrap(PublicKey key, byte[] secret) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // want: java-rsa-encrypt
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(secret);
    }
}
