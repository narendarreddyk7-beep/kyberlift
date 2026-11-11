package main

import "strings"

// Purpose values shared with the Python finding schema
// (packages/kyberlift/schema.py). Keep both sides in sync.
const (
	PurposeKeyEstablishment    = "KEY_ESTABLISHMENT"
	PurposeKeyEncapsulation    = "KEY_ENCAPSULATION"
	PurposeDigitalSignature    = "DIGITAL_SIGNATURE"
	PurposePublicKeyEncryption = "PUBLIC_KEY_ENCRYPTION"
	PurposeKeyGeneration       = "KEY_GENERATION"
	PurposeCertificateUsage    = "CERTIFICATE_USAGE"
	PurposeTLSConfiguration    = "TLS_CONFIGURATION"
	PurposeUnknown             = "UNKNOWN"
)

// Detection kinds: how strong the syntactic evidence is.
const (
	KindConfirmedCall   = "CONFIRMED_CALL"        // pkg.Func(...) resolved through the file's imports
	KindAPIReference    = "API_REFERENCE"         // pkg.Func or pkg.Const referenced but not called here
	KindConfiguration   = "CONFIGURATION"         // tls.Config literal or CurvePreferences assignment
	KindHeuristicMethod = "HEURISTIC_METHOD_CALL" // method name match without type information
	KindImportOnly      = "IMPORT_ONLY"           // package imported, no supported operation detected
)

// rule describes one deterministic detection for a package-level symbol.
type rule struct {
	ID        string
	Algorithm string
	Purpose   string
	Operation string
}

// symbolRules maps import path -> exported symbol -> rule.
// Only symbols confirmed against the Go standard library documentation
// (pkg.go.dev, Go 1.24–1.27) are listed. See docs/architecture-decisions.md.
var symbolRules = map[string]map[string]rule{
	"crypto/rsa": {
		"GenerateKey":               {"go-rsa-keygen", "RSA", PurposeKeyGeneration, "key-generation"},
		"GenerateMultiPrimeKey":     {"go-rsa-keygen", "RSA", PurposeKeyGeneration, "key-generation"},
		"EncryptOAEP":               {"go-rsa-encrypt", "RSA-OAEP", PurposePublicKeyEncryption, "encrypt"},
		"DecryptOAEP":               {"go-rsa-encrypt", "RSA-OAEP", PurposePublicKeyEncryption, "decrypt"},
		"EncryptPKCS1v15":           {"go-rsa-encrypt", "RSA-PKCS1v15", PurposePublicKeyEncryption, "encrypt"},
		"DecryptPKCS1v15":           {"go-rsa-encrypt", "RSA-PKCS1v15", PurposePublicKeyEncryption, "decrypt"},
		"DecryptPKCS1v15SessionKey": {"go-rsa-encrypt", "RSA-PKCS1v15", PurposePublicKeyEncryption, "decrypt"},
		"SignPKCS1v15":              {"go-rsa-sign", "RSA-PKCS1v15", PurposeDigitalSignature, "sign"},
		"VerifyPKCS1v15":            {"go-rsa-sign", "RSA-PKCS1v15", PurposeDigitalSignature, "verify"},
		"SignPSS":                   {"go-rsa-sign", "RSA-PSS", PurposeDigitalSignature, "sign"},
		"VerifyPSS":                 {"go-rsa-sign", "RSA-PSS", PurposeDigitalSignature, "verify"},
	},
	"crypto/ecdsa": {
		"GenerateKey": {"go-ecdsa-keygen", "ECDSA", PurposeKeyGeneration, "key-generation"},
		"Sign":        {"go-ecdsa-sign", "ECDSA", PurposeDigitalSignature, "sign"},
		"SignASN1":    {"go-ecdsa-sign", "ECDSA", PurposeDigitalSignature, "sign"},
		"Verify":      {"go-ecdsa-sign", "ECDSA", PurposeDigitalSignature, "verify"},
		"VerifyASN1":  {"go-ecdsa-sign", "ECDSA", PurposeDigitalSignature, "verify"},
	},
	"crypto/ed25519": {
		"GenerateKey":       {"go-ed25519-keygen", "Ed25519", PurposeKeyGeneration, "key-generation"},
		"Sign":              {"go-ed25519-sign", "Ed25519", PurposeDigitalSignature, "sign"},
		"Verify":            {"go-ed25519-sign", "Ed25519", PurposeDigitalSignature, "verify"},
		"VerifyWithOptions": {"go-ed25519-sign", "Ed25519", PurposeDigitalSignature, "verify"},
	},
	"crypto/ecdh": {
		"P256":   {"go-ecdh-curve", "ECDH (P-256)", PurposeKeyEstablishment, "curve-selection"},
		"P384":   {"go-ecdh-curve", "ECDH (P-384)", PurposeKeyEstablishment, "curve-selection"},
		"P521":   {"go-ecdh-curve", "ECDH (P-521)", PurposeKeyEstablishment, "curve-selection"},
		"X25519": {"go-ecdh-curve", "X25519", PurposeKeyEstablishment, "curve-selection"},
	},
	// crypto/elliptic curves are shared by ECDSA and (legacy) ECDH code, so
	// the purpose cannot be decided from the curve selection alone.
	"crypto/elliptic": {
		"P224": {"go-elliptic-curve", "ECC (P-224)", PurposeUnknown, "curve-selection"},
		"P256": {"go-elliptic-curve", "ECC (P-256)", PurposeUnknown, "curve-selection"},
		"P384": {"go-elliptic-curve", "ECC (P-384)", PurposeUnknown, "curve-selection"},
		"P521": {"go-elliptic-curve", "ECC (P-521)", PurposeUnknown, "curve-selection"},
	},
	"golang.org/x/crypto/curve25519": {
		"X25519":         {"go-x25519", "X25519", PurposeKeyEstablishment, "key-agreement"},
		"ScalarMult":     {"go-x25519", "X25519", PurposeKeyEstablishment, "key-agreement"},
		"ScalarBaseMult": {"go-x25519", "X25519", PurposeKeyEstablishment, "key-agreement"},
	},
	"crypto/x509": {
		"CreateCertificate":        {"go-x509-create", "X.509 (signature algorithm not statically determined)", PurposeCertificateUsage, "certificate-issuance"},
		"CreateCertificateRequest": {"go-x509-create", "X.509 (signature algorithm not statically determined)", PurposeCertificateUsage, "certificate-request"},
		// SignatureAlgorithm constants.
		"SHA256WithRSA":    {"go-x509-sigalg", "RSA-PKCS1v15", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"SHA384WithRSA":    {"go-x509-sigalg", "RSA-PKCS1v15", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"SHA512WithRSA":    {"go-x509-sigalg", "RSA-PKCS1v15", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"SHA256WithRSAPSS": {"go-x509-sigalg", "RSA-PSS", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"SHA384WithRSAPSS": {"go-x509-sigalg", "RSA-PSS", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"SHA512WithRSAPSS": {"go-x509-sigalg", "RSA-PSS", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"ECDSAWithSHA256":  {"go-x509-sigalg", "ECDSA", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"ECDSAWithSHA384":  {"go-x509-sigalg", "ECDSA", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"ECDSAWithSHA512":  {"go-x509-sigalg", "ECDSA", PurposeCertificateUsage, "certificate-signature-algorithm"},
		"PureEd25519":      {"go-x509-sigalg", "Ed25519", PurposeCertificateUsage, "certificate-signature-algorithm"},
	},
	// crypto/mlkem (FIPS 203) — in the standard library since Go 1.24.
	"crypto/mlkem": {
		"GenerateKey768":          {"go-mlkem", "ML-KEM-768", PurposeKeyEncapsulation, "key-generation"},
		"NewDecapsulationKey768":  {"go-mlkem", "ML-KEM-768", PurposeKeyEncapsulation, "key-import"},
		"NewEncapsulationKey768":  {"go-mlkem", "ML-KEM-768", PurposeKeyEncapsulation, "key-import"},
		"GenerateKey1024":         {"go-mlkem", "ML-KEM-1024", PurposeKeyEncapsulation, "key-generation"},
		"NewDecapsulationKey1024": {"go-mlkem", "ML-KEM-1024", PurposeKeyEncapsulation, "key-import"},
		"NewEncapsulationKey1024": {"go-mlkem", "ML-KEM-1024", PurposeKeyEncapsulation, "key-import"},
	},
}

// packageRules match any exported function called on a third-party
// post-quantum package. The Go standard library has no public ML-DSA or
// SLH-DSA package as of the documentation reviewed, so these come from
// Cloudflare CIRCL (BSD-3-Clause).
var packageRules = map[string]rule{
	"github.com/cloudflare/circl/kem/mlkem/mlkem512":  {"go-circl-mlkem", "ML-KEM-512", PurposeKeyEncapsulation, ""},
	"github.com/cloudflare/circl/kem/mlkem/mlkem768":  {"go-circl-mlkem", "ML-KEM-768", PurposeKeyEncapsulation, ""},
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024": {"go-circl-mlkem", "ML-KEM-1024", PurposeKeyEncapsulation, ""},
	"github.com/cloudflare/circl/sign/mldsa/mldsa44":  {"go-circl-mldsa", "ML-DSA-44", PurposeDigitalSignature, ""},
	"github.com/cloudflare/circl/sign/mldsa/mldsa65":  {"go-circl-mldsa", "ML-DSA-65", PurposeDigitalSignature, ""},
	"github.com/cloudflare/circl/sign/mldsa/mldsa87":  {"go-circl-mldsa", "ML-DSA-87", PurposeDigitalSignature, ""},
}

// methodRule is a heuristic: a method name that strongly suggests an
// operation, only considered when the file imports RequiresImport.
// Without type information this cannot be confirmed, so confidence is MEDIUM.
type methodRule struct {
	rule
	RequiresImport string
}

var methodRules = map[string][]methodRule{
	"ECDH": {
		{rule{"go-ecdh-agree", "ECDH", PurposeKeyEstablishment, "key-agreement"}, "crypto/ecdh"},
	},
	"Encapsulate": {
		{rule{"go-mlkem-method", "ML-KEM", PurposeKeyEncapsulation, "encapsulate"}, "crypto/mlkem"},
	},
	"Decapsulate": {
		{rule{"go-mlkem-method", "ML-KEM", PurposeKeyEncapsulation, "decapsulate"}, "crypto/mlkem"},
	},
}

// tlsGroup describes a crypto/tls CurveID constant.
type tlsGroup struct {
	Name   string // display name
	Hybrid bool   // classical + ML-KEM hybrid
	PurePQ bool   // ML-KEM only
	Since  string // first Go release documenting the constant in default/API use
}

var tlsGroups = map[string]tlsGroup{
	"CurveP256":          {"P-256", false, false, ""},
	"CurveP384":          {"P-384", false, false, ""},
	"CurveP521":          {"P-521", false, false, ""},
	"X25519":             {"X25519", false, false, ""},
	"X25519MLKEM768":     {"X25519MLKEM768", true, false, "go1.24"},
	"SecP256r1MLKEM768":  {"SecP256r1MLKEM768", true, false, "go1.26"},
	"SecP384r1MLKEM1024": {"SecP384r1MLKEM1024", true, false, "go1.26"},
	"MLKEM1024":          {"MLKEM1024", false, true, ""},
}

// watchedImports are packages for which an import with no detected
// operation is still worth recording as an IMPORT_ONLY (unconfirmed) note.
var watchedImports = map[string]string{
	"crypto/rsa":                     "RSA",
	"crypto/ecdsa":                   "ECDSA",
	"crypto/ed25519":                 "Ed25519",
	"crypto/ecdh":                    "ECDH",
	"crypto/elliptic":                "ECC",
	"crypto/dsa":                     "DSA",
	"crypto/tls":                     "TLS",
	"crypto/x509":                    "X.509",
	"crypto/mlkem":                   "ML-KEM",
	"golang.org/x/crypto/curve25519": "X25519",
}

func watchedAlgorithm(path string) (string, bool) {
	if a, ok := watchedImports[path]; ok {
		return a, true
	}
	if r, ok := packageRules[path]; ok {
		return r.Algorithm, true
	}
	if strings.HasPrefix(path, "github.com/cloudflare/circl/") {
		return "CIRCL (" + strings.TrimPrefix(path, "github.com/cloudflare/circl/") + ")", true
	}
	return "", false
}
