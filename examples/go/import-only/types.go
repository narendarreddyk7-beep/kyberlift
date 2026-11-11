// Fixture: crypto/rsa imported only for a type. No operation is performed here.
package keys

import "crypto/rsa" // want: go-import-only

type Holder struct {
	Public *rsa.PublicKey
}
