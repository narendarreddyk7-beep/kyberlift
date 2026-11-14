package bench.tls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

public class Client {
    public SSLContext context() throws Exception {
        return SSLContext.getInstance("TLS"); // want: java-tls-context
    }

    public void pin(SSLParameters params) {
        params.setNamedGroups(new String[] {"x25519", "secp256r1"}); // want: java-tls-named-groups
    }
}
