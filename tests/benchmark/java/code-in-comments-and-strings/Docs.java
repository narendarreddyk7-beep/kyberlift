package bench.docs;

import java.security.KeyPairGenerator;

public class Docs {
    // Example: KeyPairGenerator.getInstance("RSA")
    /* Signature.getInstance("SHA1withDSA") */
    String help = "call KeyPairGenerator.getInstance(\"RSA\") to start";
    String block = """
        KeyPairGenerator.getInstance("EC")
        """;

    public Object real() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519"); // want: java-eddsa
    }
}
