package h4.server;

import java.net.ServerSocket;
import javax.net.ssl.SSLServerSocketFactory;

public class Listener {
    public ServerSocket listen(int port) throws Exception {
        return SSLServerSocketFactory.getDefault().createServerSocket(port); // want: java-tls-context
    }
}
