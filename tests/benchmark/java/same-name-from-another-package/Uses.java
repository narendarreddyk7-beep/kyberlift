package bench.other;

import com.acme.pdf.Signature;

// com.acme.pdf.Signature is not java.security.Signature, so no JCA call is claimed. The string still
// names an RSA signature, reported as a medium-confidence reference.
public class Uses {
    public Object field() {
        return Signature.getInstance("SHA256withRSA"); // want: java-rsa-sign
    }
}
