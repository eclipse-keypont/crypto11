//go:build go1.27

// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mldsaContext(t *testing.T) *Context {
	t.Helper()
	ctx := testContext(t)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA_KEY_PAIR_GEN)
	return ctx
}

func TestGenerateMLDSAKeyPair(t *testing.T) {
	ctx := mldsaContext(t)

	tests := []struct {
		name   string
		params mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id := randomBytes()

			key, err := ctx.GenerateMLDSAKeyPair(id, tc.params)
			require.NoError(t, err)
			require.NotNil(t, key)
			t.Cleanup(func() { _ = key.Delete() })

			pub, ok := key.Public().(*mldsa.PublicKey)
			require.True(t, ok, "expected *mldsa.PublicKey, got %T", key.Public())

			testMLDSASigning(t, key, pub)

			key2, err := ctx.FindKeyPair(id, nil)
			require.NoError(t, err)
			require.IsType(t, &pkcs11PrivateKeyMLDSA{}, key2)
			assert.Equal(t, pub, key2.Public(), "the key found by id must export the same public key")
			testMLDSASigning(t, key2, pub)
		})
	}
}

func TestGenerateMLDSAKeyPairWithLabel(t *testing.T) {
	ctx := mldsaContext(t)

	tests := []struct {
		name   string
		params mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id := randomBytes()
			label := randomBytes()

			key, err := ctx.GenerateMLDSAKeyPairWithLabel(id, label, tc.params)
			require.NoError(t, err)
			require.NotNil(t, key)
			t.Cleanup(func() { _ = key.Delete() })

			pub, ok := key.Public().(*mldsa.PublicKey)
			require.True(t, ok, "expected *mldsa.PublicKey, got %T", key.Public())

			testMLDSASigning(t, key, pub)

			key2, err := ctx.FindKeyPair(id, nil)
			require.NoError(t, err)
			require.IsType(t, &pkcs11PrivateKeyMLDSA{}, key2)
			assert.Equal(t, pub, key2.Public(), "the key found by id must export the same public key")
			testMLDSASigning(t, key2, pub)

			key3, err := ctx.FindKeyPair(nil, label)
			require.NoError(t, err)
			require.IsType(t, &pkcs11PrivateKeyMLDSA{}, key3)
			assert.Equal(t, pub, key3.Public(), "the key found by label must export the same public key")
			testMLDSASigning(t, key3, pub)

			key4, err := ctx.FindKeyPair(id, label)
			require.NoError(t, err)
			require.IsType(t, &pkcs11PrivateKeyMLDSA{}, key4)
			assert.Equal(t, pub, key4.Public(), "the key found by id and label must export the same public key")
			testMLDSASigning(t, key4, pub)
		})
	}
}

func testMLDSASigning(t *testing.T, key crypto.Signer, pub *mldsa.PublicKey) {
	t.Helper()

	message := []byte("sign me with ML-DSA")

	for name, opts := range map[string]crypto.SignerOpts{
		"nil":             nil,
		"crypto.Hash(0)":  crypto.Hash(0),
		"mldsa.Options{}": &mldsa.Options{},
		"mldsa.Options with context": &mldsa.Options{
			Context: "the signing context",
		},
		"mldsa.Options with max context": &mldsa.Options{
			Context: strings.Repeat("c", 255),
		},
	} {
		var verifyOptions *mldsa.Options
		if o, ok := opts.(*mldsa.Options); ok {
			verifyOptions = o
		}

		// Sign

		sig1, err := key.Sign(rand.Reader, message, opts)
		require.NoError(t, err, "Sign with opts %s", name)
		assert.NoError(t, mldsa.Verify(pub, message, sig1, verifyOptions), "opts %s: signature failed to verify", name)
		assert.Len(t, sig1, pub.Parameters().SignatureSize())
		assert.Error(t, mldsa.Verify(pub, message, sig1, &mldsa.Options{
			Context: "unexpected context",
		}))

		// The extra signing methods are reached through MLDSASigner, as a
		// caller does.
		signer, ok := key.(MLDSASigner)
		require.True(t, ok, "%T does not implement MLDSASigner", key)

		// SignDeterministic

		sig1, err = signer.SignDeterministic(message, opts)
		require.NoError(t, err, "SignDeterministic with opts %s", name)
		assert.NoError(t, mldsa.Verify(pub, message, sig1, verifyOptions), "opts %s: signature failed to verify", name)
		assert.Len(t, sig1, pub.Parameters().SignatureSize())
		assert.Error(t, mldsa.Verify(pub, message, sig1, &mldsa.Options{
			Context: "unexpected context",
		}))

		sig2, err := signer.SignDeterministic(message, opts)
		require.NoError(t, err, "SignDeterministic with opts %s", name)
		assert.Equal(t, sig1, sig2)

		// SignHedge

		sig1, err = signer.SignHedge(message, opts)
		require.NoError(t, err, "SignHedge with opts %s", name)
		assert.NoError(t, mldsa.Verify(pub, message, sig1, verifyOptions), "opts %s: signature failed to verify", name)
		assert.Len(t, sig1, pub.Parameters().SignatureSize())
		assert.Error(t, mldsa.Verify(pub, message, sig1, &mldsa.Options{
			Context: "unexpected context",
		}))

		// A hedged signature uses a fresh random nonce, so two signatures over
		// the same message are different.
		sig2, err = signer.SignHedge(message, opts)
		require.NoError(t, err, "SignHedge with opts %s", name)
		assert.NoError(t, mldsa.Verify(pub, message, sig2, verifyOptions), "opts %s: signature failed to verify", name)
		assert.Len(t, sig2, pub.Parameters().SignatureSize())
		assert.NotEqual(t, sig1, sig2)

		mu := make([]byte, 64)
		_, err = io.ReadFull(rand.Reader, mu)
		require.NoError(t, err)

		signers := map[string]func([]byte, crypto.SignerOpts) ([]byte, error){
			"Sign": func(m []byte, o crypto.SignerOpts) ([]byte, error) {
				return key.Sign(rand.Reader, m, o)
			},
			"SignDeterministic": signer.SignDeterministic,
			"SignHedge":         signer.SignHedge,
		}
		for method, sign := range signers {
			// Large context
			sig, err := sign(message, &mldsa.Options{Context: strings.Repeat("c", 256)})
			assert.Error(t, err, "%s with a 256-byte context", method)
			assert.Nil(t, sig, "%s with a 256-byte context", method)

			// External Mu
			sig, err = sign(mu, crypto.MLDSAMu)
			assert.ErrorIs(t, err, errInvalidMLDSASignerOpts, "%s with crypto.MLDSAMu", method)
			assert.Nil(t, sig, "%s with crypto.MLDSAMu", method)

			// Unsupported
			sig, err = sign(mu, crypto.SHA512)
			assert.ErrorIs(t, err, errInvalidMLDSASignerOpts, "%s with crypto.SHA512", method)
			assert.Nil(t, sig, "%s with crypto.SHA512", method)
		}
	}
}

func init() {
	pairingCases = append(pairingCases, pairingCase{
		name: "ML-DSA", mech: pkcs11.CKM_ML_DSA_KEY_PAIR_GEN,
		generate: func(ctx *Context, id, label []byte) (Signer, error) {
			return ctx.GenerateMLDSAKeyPairWithLabel(id, label, mldsa.MLDSA44())
		},
		other: func() (crypto.PublicKey, error) {
			k, err := mldsa.GenerateKey(mldsa.MLDSA44())
			if err != nil {
				return nil, err
			}
			return k.PublicKey(), nil
		},
	})
}

// mldsaPublicKeyAttributes returns the key-specific attributes of a public key object for pub.
func mldsaPublicKeyAttributes(t *testing.T, pub *mldsaPublicKey) []*pkcs11.Attribute {
	t.Helper()
	var parameterSet uint
	switch pub.Parameters() {
	case mldsa.MLDSA44():
		parameterSet = pkcs11.CKP_ML_DSA_44
	case mldsa.MLDSA65():
		parameterSet = pkcs11.CKP_ML_DSA_65
	case mldsa.MLDSA87():
		parameterSet = pkcs11.CKP_ML_DSA_87
	default:
		t.Fatalf("unsupported ML-DSA parameters %s", pub.Parameters())
	}
	return []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_DSA),
		pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, parameterSet),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, pub.Bytes()),
	}
}

// generateMLDSAKey generates an ML-DSA-44 key pair on the token, deleted when the test ends.
func generateMLDSAKey(t *testing.T, ctx *Context, id, label []byte) (Signer, *mldsa.PublicKey) {
	t.Helper()
	var (
		key Signer
		err error
	)
	if label == nil {
		key, err = ctx.GenerateMLDSAKeyPair(id, mldsa.MLDSA44())
	} else {
		key, err = ctx.GenerateMLDSAKeyPairWithLabel(id, label, mldsa.MLDSA44())
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = key.Delete() })
	pub, ok := key.Public().(*mldsa.PublicKey)
	require.True(t, ok, "expected *mldsa.PublicKey, got %T", key.Public())
	return key, pub
}

func TestGetMLDSAParameters(t *testing.T) {
	for _, tc := range []struct {
		name         string
		parameterSet uint
		want         mldsa.Parameters
	}{
		{"ML-DSA-44", pkcs11.CKP_ML_DSA_44, mldsa.MLDSA44()},
		{"ML-DSA-65", pkcs11.CKP_ML_DSA_65, mldsa.MLDSA65()},
		{"ML-DSA-87", pkcs11.CKP_ML_DSA_87, mldsa.MLDSA87()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Encoded as the binding does, in the platform's CK_ULONG size and byte order.
			value := pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, tc.parameterSet).Value
			got, err := getMLDSAParameters(value)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for _, parameterSet := range []uint{0, 4, 42} {
		t.Run(fmt.Sprintf("unsupported %d", parameterSet), func(t *testing.T) {
			_, err := getMLDSAParameters(pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, parameterSet).Value)
			assert.ErrorIs(t, err, errUnsupportedMLDSAParameters)
		})
	}
}

func TestNewMLDSAMechanism(t *testing.T) {
	valid := map[string]crypto.SignerOpts{
		"nil":                        nil,
		"crypto.Hash(0)":             crypto.Hash(0),
		"empty mldsa.Options":        &mldsa.Options{},
		"mldsa.Options with context": &mldsa.Options{Context: "context"},
		"max context":                &mldsa.Options{Context: strings.Repeat("c", 255)},
	}
	invalid := map[string]crypto.SignerOpts{
		"crypto.MLDSAMu":  crypto.MLDSAMu,
		"crypto.SHA256":   crypto.SHA256,
		"crypto.SHA512":   crypto.SHA512,
		"rsa.PSSOptions":  &rsa.PSSOptions{Hash: crypto.SHA256},
		"ed25519.Options": &ed25519.Options{Hash: crypto.SHA512},
	}
	for _, hedgeVariant := range []uint{pkcs11.CKH_HEDGE_PREFERRED, pkcs11.CKH_HEDGE_REQUIRED, pkcs11.CKH_DETERMINISTIC_REQUIRED} {
		t.Run(fmt.Sprintf("hedgeVariant=%#x", hedgeVariant), func(t *testing.T) {
			for name, opts := range valid {
				mech, err := newMLDSAMechanism(opts, hedgeVariant)
				require.NoError(t, err, name)
				assert.Equal(t, uint(pkcs11.CKM_ML_DSA), mech.Mechanism, name)
			}
			for name, opts := range invalid {
				mech, err := newMLDSAMechanism(opts, hedgeVariant)
				assert.ErrorIs(t, err, errInvalidMLDSASignerOpts, name)
				assert.Nil(t, mech, name)
			}

			// A context longer than 255 bytes cannot be encoded.
			mech, err := newMLDSAMechanism(&mldsa.Options{Context: strings.Repeat("c", 256)}, hedgeVariant)
			assert.Error(t, err)
			assert.Nil(t, mech)
		})
	}
}

func TestMakeMLDSAKeyPairFromCertificateKey(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ed25519Pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// With no public key object, the public key comes from a certificate and is not read from
	// the token, so no session is needed.
	priv := &pkcs11PrivateKey{}
	signer, err := makeMLDSAKeyPair(nil, priv, nil, mldsaKey.PublicKey())
	require.NoError(t, err)
	require.IsType(t, &pkcs11PrivateKeyMLDSA{}, signer)
	assert.Equal(t, mldsaKey.PublicKey(), signer.Public())

	for name, pub := range map[string]crypto.PublicKey{
		"nil":     nil,
		"ECDSA":   &ecdsaKey.PublicKey,
		"Ed25519": ed25519Pub,
		"RSA":     &rsaKey.PublicKey,
	} {
		signer, err := makeMLDSAKeyPair(nil, priv, nil, pub)
		assert.ErrorIs(t, err, errUnsupportedKeyType, name)
		assert.Nil(t, signer, name)
	}
}

func TestMLDSAPairProbe(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	otherParams, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	message := randomBytes()
	sig, err := key.Sign(rand.Reader, message, crypto.Hash(0))
	require.NoError(t, err)

	// probeSig is already set, so probe does not sign on the token.
	v := &pairVerifier{canProbe: true, probeMsg: message, probeSig: sig}
	assert.Equal(t, pairVerified, v.check(key.PublicKey()))
	assert.Equal(t, pairMismatch, v.check(other.PublicKey()))
	assert.Equal(t, pairMismatch, v.check(otherParams.PublicKey()))
	assert.Equal(t, pairMismatch, v.check(&ecdsaKey.PublicKey))

	assert.NoError(t, verifyMLDSASignature(key.PublicKey(), message, sig))
	assert.Error(t, verifyMLDSASignature(other.PublicKey(), message, sig))
	assert.ErrorIs(t, verifyMLDSASignature(&ecdsaKey.PublicKey, message, sig), errUnsupportedKeyType)

	assert.NoError(t, checkMLDSASignature(key.PublicKey(), message, sig, crypto.Hash(0)))
	assert.ErrorIs(t, checkMLDSASignature(other.PublicKey(), message, sig, crypto.Hash(0)), errSignatureCheck)
	// check returns nil for non mldsa keys
	assert.NoError(t, checkMLDSASignature(&ecdsaKey.PublicKey, message, sig, crypto.Hash(0)))
}

func TestGenerateMLDSAKeyPairInvalidParameters(t *testing.T) {
	ctx := testContext(t)

	t.Run("unsupported parameters", func(t *testing.T) {
		id := randomBytes()
		_, err := ctx.GenerateMLDSAKeyPair(id, mldsa.Parameters{})
		assert.ErrorIs(t, err, errUnsupportedMLDSAParameters)
		_, err = ctx.GenerateMLDSAKeyPairWithLabel(id, randomBytes(), mldsa.Parameters{})
		assert.ErrorIs(t, err, errUnsupportedMLDSAParameters)
		_, err = ctx.GenerateMLDSAKeyPairWithAttributes(NewAttributeSet(), NewAttributeSet(), mldsa.Parameters{})
		assert.ErrorIs(t, err, errUnsupportedMLDSAParameters)
	})

	// A CKA_PARAMETER_SET already in the template must agree with params, and is checked before
	// anything is generated.
	for name, parameterSet := range map[string]uint{
		"mismatched parameter set":  pkcs11.CKP_ML_DSA_87,
		"unsupported parameter set": 42,
	} {
		t.Run(name, func(t *testing.T) {
			id := randomBytes()
			public, err := NewAttributeSetWithID(id)
			require.NoError(t, err)
			private := public.Copy()
			require.NoError(t, public.Set(pkcs11.CKA_PARAMETER_SET, parameterSet))

			key, err := ctx.GenerateMLDSAKeyPairWithAttributes(public, private, mldsa.MLDSA44())
			assert.Error(t, err)
			assert.Nil(t, key)

			found, err := ctx.FindKeyPairs(id, nil)
			require.NoError(t, err)
			assert.Empty(t, found, "no key pair must be generated")
		})

		t.Run(name+" in private template", func(t *testing.T) {
			id := randomBytes()
			public, err := NewAttributeSetWithID(id)
			require.NoError(t, err)
			private := public.Copy()
			require.NoError(t, private.Set(pkcs11.CKA_PARAMETER_SET, parameterSet))

			key, err := ctx.GenerateMLDSAKeyPairWithAttributes(public, private, mldsa.MLDSA44())
			assert.Error(t, err)
			assert.Nil(t, key)

			found, err := ctx.FindKeyPairs(id, nil)
			require.NoError(t, err)
			assert.Empty(t, found, "no key pair must be generated")
		})
	}
}

func TestGenerateMLDSAKeyPairAfterClose(t *testing.T) {
	ctx, err := Configure(testConfig(t))
	require.NoError(t, err)
	require.NoError(t, ctx.Close())

	_, err = ctx.GenerateMLDSAKeyPair(randomBytes(), mldsa.MLDSA44())
	assert.Equal(t, errClosed, err)
	_, err = ctx.GenerateMLDSAKeyPairWithLabel(randomBytes(), randomBytes(), mldsa.MLDSA44())
	assert.Equal(t, errClosed, err)
	_, err = ctx.GenerateMLDSAKeyPairWithAttributes(NewAttributeSet(), NewAttributeSet(), mldsa.MLDSA44())
	assert.Equal(t, errClosed, err)
}

func TestFindMLDSAPrivateKey(t *testing.T) {
	ctx := mldsaContext(t)
	id, label := randomBytes(), randomBytes()
	_, pub := generateMLDSAKey(t, ctx, id, label)

	check := func(t *testing.T, key PrivateKey) {
		t.Helper()
		require.IsType(t, &pkcs11PrivateKeyMLDSA{}, key)
		assert.Equal(t, uint(pkcs11.CKK_ML_DSA), key.KeyType())
		message := []byte("sign me with a private key")
		sig, err := key.Sign(rand.Reader, message, nil)
		require.NoError(t, err)
		assert.NoError(t, mldsa.Verify(pub, message, sig, nil))

		mldsaKey := key.(*pkcs11PrivateKeyMLDSA)
		sig, err = mldsaKey.SignDeterministic(message, nil)
		require.NoError(t, err)
		assert.NoError(t, mldsa.Verify(pub, message, sig, nil))

		sig, err = mldsaKey.SignHedge(message, nil)
		require.NoError(t, err)
		assert.NoError(t, mldsa.Verify(pub, message, sig, nil))
	}

	key, err := ctx.FindPrivateKey(id, nil)
	require.NoError(t, err)
	check(t, key)

	key, err = ctx.FindPrivateKey(nil, label)
	require.NoError(t, err)
	check(t, key)

	keys, err := ctx.FindPrivateKeys(id, nil)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	check(t, keys[0])

	attrs := NewAttributeSet()
	require.NoError(t, attrs.Set(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_DSA))
	keys, err = ctx.FindPrivateKeysWithAttributes(attrs)
	require.NoError(t, err)
	requireKeysFound(t, ctx, keys, [][]byte{id}, "FindPrivateKeysWithAttributes(CkaKeyType=CKK_ML_DSA)")
}

func TestFindMLDSAKeyPairs(t *testing.T) {
	ctx := mldsaContext(t)
	ids := [][]byte{randomBytes(), randomBytes()}
	for _, id := range ids {
		generateMLDSAKey(t, ctx, id, nil)
	}

	attrs := NewAttributeSet()
	require.NoError(t, attrs.Set(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_DSA))
	keys, err := ctx.FindKeyPairsWithAttributes(attrs)
	require.NoError(t, err)
	requireKeysFound(t, ctx, keys, ids, "FindKeyPairsWithAttributes(CkaKeyType=CKK_ML_DSA)")

	keys, err = ctx.FindAllKeyPairs()
	require.NoError(t, err)
	requireKeysFound(t, ctx, keys, ids, "FindAllKeyPairs")
}

func TestMLDSAAttributes(t *testing.T) {
	ctx := mldsaContext(t)
	id, label := randomBytes(), randomBytes()
	key, pub := generateMLDSAKey(t, ctx, id, label)
	parameterSet := pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, pkcs11.CKP_ML_DSA_44).Value

	attrs, err := ctx.GetAttributes(key, []AttributeType{CkaKeyType, CkaParameterSet, CkaLabel})
	require.NoError(t, err)
	assert.Equal(t, uint(pkcs11.CKK_ML_DSA), pkcs11.BytesToULong(attrs[pkcs11.CKA_KEY_TYPE].Value))
	assert.Equal(t, parameterSet, attrs[pkcs11.CKA_PARAMETER_SET].Value)
	assert.Equal(t, label, attrs[pkcs11.CKA_LABEL].Value)

	attr, err := ctx.GetAttribute(key, CkaId)
	require.NoError(t, err)
	assert.Equal(t, id, attr.Value)

	pubAttrs, err := ctx.GetPubAttributes(key, []AttributeType{CkaParameterSet, CkaValue})
	require.NoError(t, err)
	assert.Equal(t, parameterSet, pubAttrs[pkcs11.CKA_PARAMETER_SET].Value)
	assert.Equal(t, pub.Bytes(), pubAttrs[pkcs11.CKA_VALUE].Value)

	pubAttr, err := ctx.GetPubAttribute(key, CkaLabel)
	require.NoError(t, err)
	assert.Equal(t, label, pubAttr.Value)
}

func TestMLDSAEmptyMessage(t *testing.T) {
	// MaxSessions = 2: the next Sign reuses the session, exposing an operation left active.
	cfg := testConfig(t)
	cfg.MaxSessions = 2
	ctx, err := Configure(cfg)
	require.NoError(t, err)
	defer ctx.Close()
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA_KEY_PAIR_GEN)

	key, pub := generateMLDSAKey(t, ctx, randomBytes(), nil)
	keyDet := key.(*pkcs11PrivateKeyMLDSA)
	for name, message := range map[string][]byte{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			sig, err := key.Sign(rand.Reader, message, nil)
			require.NoError(t, err)
			assert.NoError(t, mldsa.Verify(pub, message, sig, nil), "signature over the empty message must verify")

			sig, err = keyDet.SignDeterministic(message, nil)
			require.NoError(t, err)
			assert.NoError(t, mldsa.Verify(pub, message, sig, nil), "deterministic signature over the empty message must verify")

			sig, err = keyDet.SignHedge(message, nil)
			require.NoError(t, err)
			assert.NoError(t, mldsa.Verify(pub, message, sig, nil), "hedged signature over the empty message must verify")

			next := []byte("sign after an empty message")
			sig, err = key.Sign(rand.Reader, next, nil)
			if assert.NoError(t, err, "the session must remain usable") {
				assert.NoError(t, mldsa.Verify(pub, next, sig, nil))
			}
		})
	}
}

func TestMLDSAInvalidOptsLeavesSessionUsable(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxSessions = 2
	ctx, err := Configure(cfg)
	require.NoError(t, err)
	defer ctx.Close()
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA_KEY_PAIR_GEN)

	key, pub := generateMLDSAKey(t, ctx, randomBytes(), nil)
	mldsaKey := key.(*pkcs11PrivateKeyMLDSA)
	message := []byte("sign me with ML-DSA")
	for method, sign := range map[string]func([]byte, crypto.SignerOpts) ([]byte, error){
		"Sign": func(m []byte, o crypto.SignerOpts) ([]byte, error) {
			return key.Sign(rand.Reader, m, o)
		},
		"SignDeterministic": mldsaKey.SignDeterministic,
		"SignHedge":         mldsaKey.SignHedge,
	} {
		t.Run(method, func(t *testing.T) {
			for name, opts := range map[string]crypto.SignerOpts{
				"crypto.MLDSAMu": crypto.MLDSAMu,
				"crypto.SHA256":  crypto.SHA256,
				"long context":   &mldsa.Options{Context: strings.Repeat("c", 256)},
			} {
				sig, err := sign(message, opts)
				assert.Error(t, err, name)
				assert.Nil(t, sig, name)
			}

			sig, err := sign(message, nil)
			require.NoError(t, err, "the session must remain usable")
			assert.NoError(t, mldsa.Verify(pub, message, sig, nil))
		})
	}
}

func TestMLDSAConcurrentSign(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxSessions = 4
	ctx, err := Configure(cfg)
	require.NoError(t, err)
	defer ctx.Close()
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA_KEY_PAIR_GEN)

	key, pub := generateMLDSAKey(t, ctx, randomBytes(), nil)
	mldsaKey := key.(*pkcs11PrivateKeyMLDSA)
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range 20 {
				message := fmt.Appendf(nil, "worker %d, message %d", worker, n)
				var (
					sig []byte
					err error
				)
				if worker%2 == 0 {
					sig, err = key.Sign(rand.Reader, message, nil)
				} else {
					sig, err = mldsaKey.SignHedge(message, nil)
				}
				if !assert.NoError(t, err) {
					return
				}
				if !assert.NoError(t, mldsa.Verify(pub, message, sig, nil)) {
					return
				}
			}
		}()
	}
	wg.Wait()
}

// mldsaSelfSignedCertificate returns a self-signed certificate for key.
func mldsaSelfSignedCertificate(t *testing.T, key Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "crypto11 ML-DSA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.NoError(t, cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature))
	return cert
}

func TestMLDSAX509(t *testing.T) {
	ctx := mldsaContext(t)
	key, pub := generateMLDSAKey(t, ctx, randomBytes(), nil)

	cert := mldsaSelfSignedCertificate(t, key)
	assert.Equal(t, pub, cert.PublicKey)
}

func TestMLDSAPairedThroughCertificate(t *testing.T) {
	skipTest(t, skipTestCert)
	ctx := mldsaContext(t)

	id := randomBytes()
	key, _ := generateMLDSAKey(t, ctx, id, nil)
	require.NoError(t, ctx.ImportCertificate(id, mldsaSelfSignedCertificate(t, key)))
	defer func() { _ = ctx.DeleteCertificate(id, nil, nil) }()

	k := key.(*pkcs11PrivateKeyMLDSA)
	destroyObject(t, ctx, k.pubKeyHandle)
	k.pubKeyHandle = pkcs11.CK_INVALID_HANDLE

	found, err := ctx.FindKeyPair(id, nil)
	require.NoError(t, err)
	require.IsType(t, &pkcs11PrivateKeyMLDSA{}, found)
	assert.Equal(t, key.Public(), found.Public())
	testMLDSASigning(t, found, found.Public().(*mldsa.PublicKey))
}

// TestMLDSAPairedCertificateMustCertifyTheKey imports a certificate for another key under an
// ML-DSA key pair's CKA_ID. With the public key object gone, it must not be taken for the key
// pair's public half.
func TestMLDSAPairedCertificateMustCertifyTheKey(t *testing.T) {
	skipTest(t, skipTestCert)
	ctx := mldsaContext(t)

	id := randomBytes()
	key, _ := generateMLDSAKey(t, ctx, id, nil)

	stranger, _ := generateMLDSAKey(t, ctx, randomBytes(), nil)
	require.NoError(t, ctx.ImportCertificate(id, mldsaSelfSignedCertificate(t, stranger)))
	defer func() { _ = ctx.DeleteCertificate(id, nil, nil) }()

	k := key.(*pkcs11PrivateKeyMLDSA)
	destroyObject(t, ctx, k.pubKeyHandle)
	k.pubKeyHandle = pkcs11.CK_INVALID_HANDLE

	found, err := ctx.FindKeyPair(id, nil)
	assert.Error(t, err, "a certificate for another key was paired")
	assert.Nil(t, found)
}

func TestCheckMLDSASignatureSize(t *testing.T) {
	key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	key87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	size44 := mldsa.MLDSA44().SignatureSize()
	size87 := mldsa.MLDSA87().SignatureSize()

	// With a known public key, only the size of its parameter set is accepted.
	assert.NoError(t, checkMLDSASignatureSize(key44.PublicKey(), make([]byte, size44)))
	assert.ErrorIs(t, checkMLDSASignatureSize(key44.PublicKey(), make([]byte, size87)), errSignatureCheck)
	assert.ErrorIs(t, checkMLDSASignatureSize(key87.PublicKey(), make([]byte, size44)), errSignatureCheck)
	assert.ErrorIs(t, checkMLDSASignatureSize(key44.PublicKey(), make([]byte, size44-1)), errSignatureCheck)
	assert.ErrorIs(t, checkMLDSASignatureSize(key44.PublicKey(), nil), errSignatureCheck)

	// With no known public key, the size of any parameter set is accepted.
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		assert.NoError(t, checkMLDSASignatureSize(nil, make([]byte, params.SignatureSize())), params.String())
	}
	assert.ErrorIs(t, checkMLDSASignatureSize(nil, make([]byte, size44+1)), errSignatureCheck)
	assert.ErrorIs(t, checkMLDSASignatureSize(nil, nil), errSignatureCheck)
}

// TestMLDSASignRefusesUnverifiedSignature gives a key pair a wrong public key.
// The signature from the token then does not verify, or does not have the
// size of the public key's parameter set, and it must not be returned.
func TestMLDSASignRefusesUnverifiedSignature(t *testing.T) {
	ctx := mldsaContext(t)
	key, _ := generateMLDSAKey(t, ctx, randomBytes(), nil)
	k := key.(*pkcs11PrivateKeyMLDSA)
	genuine := k.pubKey
	t.Cleanup(func() { k.pubKey = genuine })

	for name, params := range map[string]mldsa.Parameters{
		"same parameter set":      mldsa.MLDSA44(),
		"different parameter set": mldsa.MLDSA65(),
	} {
		t.Run(name, func(t *testing.T) {
			other, err := mldsa.GenerateKey(params)
			require.NoError(t, err)
			k.pubKey = other.PublicKey()

			message := []byte("sign me with ML-DSA")
			for method, sign := range map[string]func() ([]byte, error){
				"Sign":              func() ([]byte, error) { return k.Sign(rand.Reader, message, nil) },
				"SignDeterministic": func() ([]byte, error) { return k.SignDeterministic(message, nil) },
				"SignHedge":         func() ([]byte, error) { return k.SignHedge(message, nil) },
			} {
				sig, err := sign()
				assert.ErrorIs(t, err, errSignatureCheck, method)
				assert.Nil(t, sig, method)
			}
		})
	}
}

// TestMLDSASignersCheckWithFoundKeys is TestSignersCheckWithFoundKeys for
// ML-DSA. It signs with a key pair and with the same private key found alone,
// so that both paths run their signature check against a real token.
func TestMLDSASignersCheckWithFoundKeys(t *testing.T) {
	ctx := mldsaContext(t)
	id := randomBytes()
	pair, pub := generateMLDSAKey(t, ctx, id, nil)
	alone, err := ctx.FindPrivateKey(id, nil)
	require.NoError(t, err)

	// A key found alone is checked against CKA_PUBLIC_KEY_INFO, when the
	// token exposes it.
	if checkKey := alone.(*pkcs11PrivateKeyMLDSA).checkKey; checkKey != nil {
		assert.True(t, pub.Equal(checkKey), "the check key must be the key pair's public key")
	} else {
		t.Log("the token does not expose CKA_PUBLIC_KEY_INFO: the key found alone is not checked")
	}

	message := []byte("message")
	for name, key := range map[string]MLDSASigner{
		"pair":  pair.(MLDSASigner),
		"alone": alone.(MLDSASigner),
	} {
		for method, sign := range map[string]func() ([]byte, error){
			"Sign":              func() ([]byte, error) { return key.Sign(rand.Reader, message, nil) },
			"SignDeterministic": func() ([]byte, error) { return key.SignDeterministic(message, nil) },
			"SignHedge":         func() ([]byte, error) { return key.SignHedge(message, nil) },
		} {
			sig, err := sign()
			require.NoError(t, err, "%s: %s", name, method)
			assert.NoError(t, mldsa.Verify(pub, message, sig, nil), "%s: %s", name, method)
		}
	}
}

func TestMLDSAKeyPairDelete(t *testing.T) {
	ctx := mldsaContext(t)
	id := randomBytes()
	key, err := ctx.GenerateMLDSAKeyPair(id, mldsa.MLDSA44())
	require.NoError(t, err)
	require.Equal(t, 2, countObjectsWithID(t, ctx, id))

	_, err = ctx.FindKeyPair(id, nil)
	require.NoError(t, err)

	require.NoError(t, key.Delete())
	assert.Equal(t, 0, countObjectsWithID(t, ctx, id), "neither half may be left on the token")

	pairs, err := ctx.FindKeyPairs(id, nil)
	require.NoError(t, err)
	assert.Empty(t, pairs)
	keys, err := ctx.FindPrivateKeys(id, nil)
	require.NoError(t, err)
	assert.Empty(t, keys)
}

// TestMLDSASessionObjectKeyPair generates a key pair of session objects
// (CKA_TOKEN = false). A session object lives only as long as the session that
// created it, and a pooled session can be retired at any time, so the key pair
// must be generated on the Context's persistent session. The test retires the
// only pooled session, and the key pair must stay usable.
func TestMLDSASessionObjectKeyPair(t *testing.T) {
	// MaxSessions = 2: one persistent session and a pool of one session.
	cfg := testConfig(t)
	cfg.MaxSessions = 2
	ctx, err := Configure(cfg)
	require.NoError(t, err)
	defer ctx.Close()
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA)
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_ML_DSA_KEY_PAIR_GEN)

	id := randomBytes()
	public, err := NewAttributeSetWithID(id)
	require.NoError(t, err)
	require.NoError(t, public.Set(pkcs11.CKA_TOKEN, false))
	private := public.Copy()

	key, err := ctx.GenerateMLDSAKeyPairWithAttributes(public, private, mldsa.MLDSA44())
	require.NoError(t, err)
	defer func() { _ = key.Delete() }()
	pub := key.Public().(*mldsa.PublicKey)

	// Retire the pooled session, as an error that kills a session does.
	session, err := ctx.getSession()
	require.NoError(t, err)
	ctx.putSession(session, pkcs11.Error(pkcs11.CKR_SESSION_CLOSED))

	for _, getAttributes := range []func(any, []AttributeType) (AttributeSet, error){
		ctx.GetAttributes, ctx.GetPubAttributes,
	} {
		attrs, err := getAttributes(key, []AttributeType{CkaToken})
		require.NoError(t, err)
		assert.Equal(t, []byte{0}, attrs[pkcs11.CKA_TOKEN].Value, "CKA_TOKEN must be false")
	}

	message := []byte("sign me with a session object")
	sig, err := key.Sign(rand.Reader, message, nil)
	require.NoError(t, err, "the key pair must outlive the retired pooled session")
	assert.NoError(t, mldsa.Verify(pub, message, sig, nil))

	found, err := ctx.FindKeyPair(id, nil)
	require.NoError(t, err)
	assert.Equal(t, pub, found.Public())
}
