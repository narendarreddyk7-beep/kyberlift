package auth

// RSA signatures through a third-party JWT library. The algorithm is chosen by
// a library constant, not by a crypto/* call.

import "github.com/golang-jwt/jwt/v5"

func Token(key any) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "svc"}) // want: go-rsa-sign
	return t.SignedString(key)
}
