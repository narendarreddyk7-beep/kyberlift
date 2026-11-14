package held.bcraw;

import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.signers.Ed448Signer;

public class Raw {
    public Object engine() {
        return new RSAEngine(); // want: java-rsa-encrypt
    }

    public Object signer() {
        return new Ed448Signer(new byte[0]); // want: java-eddsa
    }
}
