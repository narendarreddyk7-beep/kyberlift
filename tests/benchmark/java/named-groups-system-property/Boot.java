package held.sysprop;

public class Boot {
    public static void main(String[] args) {
        System.setProperty("jdk.tls.namedGroups", "secp256r1,secp384r1"); // want: java-tls-named-groups
    }
}
