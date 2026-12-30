package h2.bcjca;

import java.security.KeyPairGenerator;
import java.security.Signature;

public class Bcj {
    public Object keys() throws Exception {
        return KeyPairGenerator.getInstance("ECDSA", "BC"); // want: java-ec-key
    }

    public Object sig() throws Exception {
        return Signature.getInstance("SHA256withPLAIN-ECDSA", "BC"); // want: java-ecdsa-sign
    }
}
