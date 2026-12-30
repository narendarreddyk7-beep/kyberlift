package h2.shadow;

import java.security.*;
import com.acme.crypto.*;

// Signature exists in both wildcard packages: javac would reject this as ambiguous
// if it were used unqualified, so a correct reader resolves nothing.
public class Use {
    public Object make() throws Exception {
        return java.security.KeyPairGenerator.getInstance("DSA"); // want: java-dsa-key
    }
}
