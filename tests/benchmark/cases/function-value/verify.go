package verify

import "crypto/rsa"

// The verifier is passed around as a value, not called here.
var Check = rsa.VerifyPKCS1v15 // want: go-rsa-sign
