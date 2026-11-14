package held.apache;

import javax.net.ssl.SSLContext;
import org.apache.http.ssl.SSLContexts;

public class Pool {
    public SSLContext context() {
        return SSLContexts.createDefault(); // want: java-tls-context
    }
}
