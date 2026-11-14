package bench.aes;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

// AES-GCM is symmetric; nothing to report.
public class Seal {
    public byte[] seal(SecretKey key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(data);
    }
}
