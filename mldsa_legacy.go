//go:build !go1.27

// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"crypto"
	"fmt"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
)

// mldsaSupported reports whether this build can represent ML-DSA keys.
const mldsaSupported = false

// pkcs11PrivateKeyMLDSA stands in for the ML-DSA private key type before Go
// 1.27, which has no crypto/mldsa package. It lets files built with every Go
// version, such as keys.go, name ML-DSA keys in type switches. It embeds
// pkcs11PrivateKey so that those cases can read the key's handles and context,
// as they do in the Go 1.27 type. No value of this type is ever created:
// makeMLDSAKeyPair and makeMLDSAPrivateKey return errUnsupportedKeyType, so
// those cases never match. It has no Sign method and does not implement Signer.
// From Go 1.27, mldsa.go declares the full type.
type pkcs11PrivateKeyMLDSA struct {
	pkcs11PrivateKey
}

// mldsaPublicKey stands in for mldsa.PublicKey before Go 1.27, which has no
// crypto/mldsa package. It lets files built with every Go version, such as
// pairing.go, name ML-DSA public keys in type switches. No value of this type
// is ever created, so those cases never match. From Go 1.27, mldsa.go declares
// mldsaPublicKey as an alias of mldsa.PublicKey.
type mldsaPublicKey struct{}

func makeMLDSAKeyPair(*pkcs11Session, *pkcs11PrivateKey, *pkcs11.ObjectHandle, crypto.PublicKey) (Signer, error) {
	return nil, fmt.Errorf("%w: %X", errUnsupportedKeyType, pkcs11.CKK_ML_DSA)
}

func makeMLDSAPrivateKey(*pkcs11Session, pkcs11PrivateKey) (PrivateKey, error) {
	return nil, fmt.Errorf("%w: %X", errUnsupportedKeyType, pkcs11.CKK_ML_DSA)
}

func exportMLDSAPublicKey(session *pkcs11Session, pubHandle pkcs11.ObjectHandle) (crypto.PublicKey, error) {
	return nil, fmt.Errorf("%w: %X", errUnsupportedKeyType, pkcs11.CKK_ML_DSA)
}

func verifyMLDSASignature(crypto.PublicKey, []byte, []byte) error {
	return fmt.Errorf("%w: %X", errUnsupportedKeyType, pkcs11.CKK_ML_DSA)
}
