package h4.nimbus;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import java.security.interfaces.ECPrivateKey;

public class Tokens {
    public String sign(ECPrivateKey key, String body) throws Exception {
        JWSObject jws = new JWSObject(new JWSHeader(JWSAlgorithm.ES256), new Payload(body)); // want: java-jwt-sign
        jws.sign(new ECDSASigner(key)); // want: java-jwt-sign
        return jws.serialize();
    }
}
