//go:build !go1.27

// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mldsaPublicKeyAttributes is never reached before Go 1.27: no ML-DSA public key can exist.
func mldsaPublicKeyAttributes(t *testing.T, _ *mldsaPublicKey) []*pkcs11.Attribute {
	t.Helper()
	t.Fatal("ML-DSA public keys require Go 1.27")
	return nil
}

func TestMLDSAUnsupportedBeforeGo127(t *testing.T) {
	_, err := makeMLDSAKeyPair(nil, &pkcs11PrivateKey{}, nil, nil)
	assert.ErrorIs(t, err, errUnsupportedKeyType)

	_, err = makeMLDSAPrivateKey(nil, pkcs11PrivateKey{})
	assert.ErrorIs(t, err, errUnsupportedKeyType)

	_, err = exportMLDSAPublicKey(nil, pkcs11.CK_INVALID_HANDLE)
	assert.ErrorIs(t, err, errUnsupportedKeyType)

	assert.ErrorIs(t, verifyMLDSASignature(nil, []byte("message"), []byte("signature")), errUnsupportedKeyType)

	v := &pairVerifier{canProbe: true, probeMsg: []byte("message"), probeSig: []byte("signature")}
	assert.Equal(t, pairMismatch, v.probe(&mldsaPublicKey{}))
}

// TestMLDSAKeysSkippedBeforeGo127 generates an ML-DSA key pair directly on the token. Without
// crypto/mldsa it cannot be represented: the singular lookups must fail and the plural ones must
// skip it rather than fail.
func TestMLDSAKeysSkippedBeforeGo127(t *testing.T) {
	ctx := testContext(t)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA_KEY_PAIR_GEN)

	id := randomBytes()
	var pubHandle, privHandle pkcs11.ObjectHandle
	require.NoError(t, ctx.withSession(func(session *pkcs11Session) (err error) {
		pubHandle, privHandle, err = session.ctx.GenerateKeyPair(session.handle,
			pkcs11.NewMechanism(pkcs11.CKM_ML_DSA_KEY_PAIR_GEN, nil),
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_DSA),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
				pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, pkcs11.CKP_ML_DSA_44),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
				pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
				pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			})
		return err
	}))
	defer destroyObject(t, ctx, pubHandle)
	defer destroyObject(t, ctx, privHandle)

	_, err := ctx.FindKeyPair(id, nil)
	assert.Error(t, err)
	_, err = ctx.FindPrivateKey(id, nil)
	assert.Error(t, err)

	pairs, err := ctx.FindKeyPairs(id, nil)
	require.NoError(t, err)
	assert.Empty(t, pairs)

	keys, err := ctx.FindPrivateKeys(id, nil)
	require.NoError(t, err)
	assert.Empty(t, keys)
}
