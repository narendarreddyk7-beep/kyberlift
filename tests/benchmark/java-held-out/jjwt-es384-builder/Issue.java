package h4.jjwt;

import io.jsonwebtoken.Jwts;
import java.security.PrivateKey;

public class Issue {
    public String token(PrivateKey key, String subject) {
        return Jwts.builder().subject(subject).signWith(key, Jwts.SIG.ES384).compact(); // want: java-jwt-sign
    }
}
