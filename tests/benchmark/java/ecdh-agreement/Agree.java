package bench.kex;

import javax.crypto.KeyAgreement;
import java.security.PrivateKey;
import java.security.PublicKey;

public class Agree {
    public byte[] shared(PrivateKey mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // want: java-key-agreement
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }
}
