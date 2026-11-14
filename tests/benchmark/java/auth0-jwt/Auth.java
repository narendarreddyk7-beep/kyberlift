package held.auth0;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

public class Auth {
    public String issue(RSAPublicKey pub, RSAPrivateKey priv) {
        return JWT.create().withIssuer("a").sign(Algorithm.RSA256(pub, priv)); // want: java-jwt-sign
    }
}
