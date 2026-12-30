package h2.nimbus;

import com.nimbusds.jose.crypto.RSASSASigner;
import java.security.PrivateKey;

public class Nimbus {
    public Object signer(PrivateKey key) {
        return new RSASSASigner(key); // want: java-jwt-sign
    }
}
