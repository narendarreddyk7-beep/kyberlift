package held.keystore;

import java.security.KeyStore;
import java.security.cert.CertificateFactory;

// A key store and a certificate parser hold whatever they are given; nothing can be stated.
public class Store {
    public KeyStore open() throws Exception {
        return KeyStore.getInstance("PKCS12");
    }

    public CertificateFactory x509() throws Exception {
        return CertificateFactory.getInstance("X.509");
    }
}
