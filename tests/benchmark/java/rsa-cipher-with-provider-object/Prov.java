package h2.prov;

import java.security.Provider;
import javax.crypto.Cipher;

public class Prov {
    public Cipher cipher(Provider provider) throws Exception {
        return Cipher.getInstance("RSA/NONE/OAEPWithSHA256AndMGF1Padding", provider); // want: java-rsa-encrypt
    }
}
