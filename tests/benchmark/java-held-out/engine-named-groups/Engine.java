package h4.engine;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

public class Engine {
    public SSLEngine client() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1.3"); // want: java-tls-context
        ctx.init(null, null, null);
        SSLEngine engine = ctx.createSSLEngine();
        SSLParameters p = engine.getSSLParameters();
        p.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); // want: java-tls-named-groups
        engine.setSSLParameters(p);
        return engine;
    }
}
