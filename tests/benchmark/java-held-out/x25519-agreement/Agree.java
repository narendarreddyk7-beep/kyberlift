package h4.xdh;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import javax.crypto.KeyAgreement;

public class Agree {
    public byte[] shared(PublicKey peer) throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("X25519").generateKeyPair(); // want: java-xdh
        KeyAgreement ka = KeyAgreement.getInstance("X25519"); // want: java-key-agreement
        ka.init(kp.getPrivate());
        ka.doPhase(peer, true);
        return ka.generateSecret();
    }
}
