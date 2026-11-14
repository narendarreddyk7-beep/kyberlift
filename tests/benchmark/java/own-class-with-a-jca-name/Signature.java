package bench.own;

// The project's own class, in its own package: not java.security.Signature.
public class Signature {
    public static Signature getInstance(String name) {
        return new Signature();
    }

    public static Signature rsa() {
        return Signature.getInstance("SHA256withRSA");
    }
}
