package bench.jwt;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.PrivateKey;

public class Jwt {
    public String issue(PrivateKey key) {
        return Jwts.builder().setSubject("a").signWith(key, SignatureAlgorithm.RS256).compact(); // want: java-jwt-sign
    }

    public String modern(PrivateKey key) {
        return Jwts.builder().subject("a").signWith(key, Jwts.SIG.ES256).compact(); // want: java-jwt-sign
    }
}
