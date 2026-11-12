package docs

// Example in documentation: key, _ := rsa.GenerateKey(rand.Reader, 2048)
// and tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}.

const Usage = "call rsa.SignPKCS1v15 or ecdsa.Sign to sign"

var Algorithms = []string{"RSA", "ECDSA", "Ed25519", "X25519"}
