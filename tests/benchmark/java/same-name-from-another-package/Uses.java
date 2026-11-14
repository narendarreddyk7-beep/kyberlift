package bench.other;

import com.acme.pdf.Signature;

public class Uses {
    public Object field() {
        return Signature.getInstance("SHA256withRSA");
    }
}
