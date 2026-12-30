package h4.bclight;

import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.signers.ECDSASigner;

public class Light {
    public Object rsa() {
        return new RSAKeyPairGenerator(); // want: java-rsa-key
    }

    public Object ecdsa() {
        return new ECDSASigner(); // want: java-ecdsa-sign
    }
}
