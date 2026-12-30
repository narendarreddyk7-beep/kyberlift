package h4.bcprov;

import java.security.KeyPairGenerator;
import java.security.Signature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class Sig {
    public Signature verifier() throws Exception {
        return Signature.getInstance("SHA256withECDSA", BouncyCastleProvider.PROVIDER_NAME); // want: java-ecdsa-sign
    }

    public KeyPairGenerator agreementKeys() throws Exception {
        return KeyPairGenerator.getInstance("ECDH", "BC"); // want: java-ec-key
    }
}
