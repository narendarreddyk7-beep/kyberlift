package h2.kdf;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;

// HMAC and PBKDF2 are symmetric; nothing to report.
public class Kdf {
    public Object mac() throws Exception {
        return Mac.getInstance("HmacSHA512");
    }

    public Object kdf() throws Exception {
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    }
}
