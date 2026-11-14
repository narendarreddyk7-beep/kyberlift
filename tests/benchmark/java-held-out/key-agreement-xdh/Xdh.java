package h2.xdh;

import javax.crypto.KeyAgreement;

public class Xdh {
    public KeyAgreement agreement() throws Exception {
        return KeyAgreement.getInstance("XDH"); // want: java-key-agreement
    }
}
