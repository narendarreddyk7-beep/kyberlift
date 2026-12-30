package h4.okhttp;

import java.util.List;
import okhttp3.ConnectionSpec;
import okhttp3.OkHttpClient;

public class Api {
    public OkHttpClient client() {
        return new OkHttpClient.Builder() // want: java-tls-context
                .connectionSpecs(List.of(ConnectionSpec.MODERN_TLS))
                .build();
    }
}
