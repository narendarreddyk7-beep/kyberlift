package held.http;

import java.net.http.HttpClient;

public class Fetch {
    // An HTTPS client with the JDK's default TLS settings.
    public HttpClient client() {
        return HttpClient.newHttpClient(); // want: java-tls-context
    }
}
