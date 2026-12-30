package h4.groupslist;

import java.util.List;
import javax.net.ssl.SSLParameters;

public class Groups {
    private static final List<String> GROUPS = List.of("secp256r1", "secp384r1");

    public void apply(SSLParameters params) {
        params.setNamedGroups(GROUPS.toArray(new String[0])); // want: java-tls-named-groups
    }
}
