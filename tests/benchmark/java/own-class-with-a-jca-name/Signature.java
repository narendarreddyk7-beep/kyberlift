package bench.own;

// The project's own class, in its own package: not java.security.Signature, so no JCA call is
// claimed. The string still names an RSA signature, reported as a medium-confidence reference.
public class Signature {
    public static Signature getInstance(String name) {
        return new Signature();
    }

    public static Signature rsa() {
        return Signature.getInstance("SHA256withRSA"); // want: java-rsa-sign
    }
}
