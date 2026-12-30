package h4.auth0;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;

public class Auth {
    public String sign(ECPublicKey pub, ECPrivateKey priv) {
        return JWT.create().withIssuer("svc").sign(Algorithm.ECDSA256(pub, priv)); // want: java-jwt-sign
    }
}
