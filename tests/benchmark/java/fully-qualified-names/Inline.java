package bench.inline;

public class Inline {
    public Object make() throws Exception {
        return java.security.KeyPairGenerator.getInstance("DSA"); // want: java-dsa-key
    }
}
