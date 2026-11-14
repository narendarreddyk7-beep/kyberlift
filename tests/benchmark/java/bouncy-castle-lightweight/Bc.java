package bench.bc;

import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.signers.ECDSASigner;

public class Bc {
    public Object signer() {
        return new ECDSASigner(); // want: java-ecdsa-sign
    }

    public Object agreement() {
        return new X25519Agreement(); // want: java-key-agreement
    }
}
