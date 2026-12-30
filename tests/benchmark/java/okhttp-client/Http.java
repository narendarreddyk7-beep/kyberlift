package h2.okhttp;

import okhttp3.OkHttpClient;

public class Http {
    public OkHttpClient client() {
        return new OkHttpClient(); // want: java-tls-context
    }
}
