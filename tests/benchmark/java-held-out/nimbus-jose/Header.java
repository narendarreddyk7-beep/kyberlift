package held.nimbus;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;

public class Header {
    public JWSHeader header() {
        return new JWSHeader(JWSAlgorithm.ES256); // want: java-jwt-sign
    }
}
