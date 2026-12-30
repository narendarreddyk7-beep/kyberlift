package h2.sockets;

import javax.net.ssl.SSLSocketFactory;
import javax.net.SocketFactory;

public class Sockets {
    public SocketFactory factory() {
        return SSLSocketFactory.getDefault(); // want: java-tls-context
    }
}
