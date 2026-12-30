package h2.engine;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

public class Engine {
    public SSLEngine engine(SSLContext context) {
        SSLEngine engine = context.createSSLEngine();
        SSLParameters params = engine.getSSLParameters();
        params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); // want: java-tls-named-groups
        engine.setSSLParameters(params);
        return engine;
    }
}
