package bench.hash;

import java.security.MessageDigest;
import javax.crypto.Mac;

// Hashes and MACs are not broken by Shor's algorithm; nothing to report.
public class Digest {
    public byte[] sha(byte[] d) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(d);
    }

    public Mac mac() throws Exception {
        return Mac.getInstance("HmacSHA256");
    }
}
