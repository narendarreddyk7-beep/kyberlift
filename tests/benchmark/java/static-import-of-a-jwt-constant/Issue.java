package held.jwtstatic;

import static io.jsonwebtoken.SignatureAlgorithm.RS256;
import io.jsonwebtoken.Jwts;
import java.security.PrivateKey;

public class Issue {
    public String issue(PrivateKey key) {
        return Jwts.builder().setSubject("a").signWith(key, RS256).compact(); // want: java-jwt-sign
    }
}
