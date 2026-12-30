package h4.urlconn;

import java.io.InputStream;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

public class Fetch {
    public InputStream open(String address) throws Exception {
        HttpsURLConnection conn = (HttpsURLConnection) new URL(address).openConnection(); // want: java-tls-context
        return conn.getInputStream();
    }
}
