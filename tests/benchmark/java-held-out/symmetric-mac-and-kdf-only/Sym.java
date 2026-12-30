package h4.sym;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;

public class Sym {
    public Object[] all() throws Exception {
        return new Object[] {
            Cipher.getInstance("AES/GCM/NoPadding"),
            Mac.getInstance("HmacSHA256"),
            MessageDigest.getInstance("SHA-256"),
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"),
        };
    }
}
