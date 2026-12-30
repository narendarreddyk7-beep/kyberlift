package h2.groups;

import javax.net.ssl.SSLParameters;

public class Groups {
    private static final String[] GROUPS = {"secp384r1"};

    public void pin(SSLParameters params) {
        params.setNamedGroups(GROUPS); // want: java-tls-named-groups
    }
}
