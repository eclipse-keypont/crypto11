//go:build go1.27

// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
)

// mldsaSupported reports whether this build can represent ML-DSA keys.
const mldsaSupported = true

// errUnsupportedMLDSAParameters reports an ML-DSA parameter set that crypto11
// does not support.
var errUnsupportedMLDSAParameters = errors.New("unsupported ML-DSA parameters")

// errInvalidMLDSASignerOpts reports signer options that ML-DSA signing does not
// support.
var errInvalidMLDSASignerOpts = errors.New("invalid SignerOpts")

// mldsaPublicKey is an alias of mldsa.PublicKey. The crypto/mldsa package
// exists only in Go 1.27 and later. Files that build with every Go version,
// such as pairing.go, use this alias instead of crypto/mldsa. Before Go 1.27,
// mldsa_legacy.go declares mldsaPublicKey as an empty placeholder.
type mldsaPublicKey = mldsa.PublicKey

// MLDSASigner is an ML-DSA key on the token. In addition to crypto.Signer, it
// lets the caller select the ML-DSA signing variant. Sign prefers the hedged
// variant, but the token can use the deterministic variant instead.
//
// The ML-DSA keys that this package returns implement MLDSASigner. These keys
// come from GenerateMLDSAKeyPair, the FindKeyPair family and the
// FindPrivateKey family. To use the methods of MLDSASigner, type-assert the
// key:
//
//	signer, ok := key.(crypto11.MLDSASigner)
//
// MLDSASigner requires Go 1.27 or later, because it uses crypto/mldsa.
type MLDSASigner interface {
	crypto.Signer

	// SignDeterministic signs message with the deterministic variant of
	// ML-DSA. The same message, key and opts always give the same signature.
	// It fails if the token cannot sign deterministically.
	SignDeterministic(message []byte, opts crypto.SignerOpts) (signature []byte, err error)

	// SignHedge signs message with the hedged variant of ML-DSA. The token
	// adds fresh randomness to each signature. SignHedge fails if the token
	// cannot sign with the hedged variant. It does not use the deterministic
	// variant instead.
	SignHedge(message []byte, opts crypto.SignerOpts) (signature []byte, err error)
}

// getMLDSAParameters returns the ML-DSA parameter set for the CKA_PARAMETER_SET
// value b. It returns an error that wraps errUnsupportedMLDSAParameters if b is
// not CKP_ML_DSA_44, CKP_ML_DSA_65 or CKP_ML_DSA_87.
func getMLDSAParameters(b []byte) (mldsa.Parameters, error) {
	switch pkcs11.BytesToULong(b) {
	case pkcs11.CKP_ML_DSA_44:
		return mldsa.MLDSA44(), nil
	case pkcs11.CKP_ML_DSA_65:
		return mldsa.MLDSA65(), nil
	case pkcs11.CKP_ML_DSA_87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("%w: %#x", errUnsupportedMLDSAParameters, pkcs11.BytesToULong(b))
	}
}

// exportMLDSAPublicKey reads the ML-DSA public key object pubHandle from the
// token. It returns a *mldsa.PublicKey, or a nil key and an error.
func exportMLDSAPublicKey(session *pkcs11Session, pubHandle pkcs11.ObjectHandle) (crypto.PublicKey, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, nil),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
	}
	attributes, err := session.ctx.GetAttributeValue(session.handle, pubHandle, template)
	if err != nil {
		return nil, err
	}
	if len(attributes) < len(template) {
		return nil, fmt.Errorf("cryptoki: GetAttributeValue: returned an unexpected number of attributes")
	}

	params, err := getMLDSAParameters(attributes[0].Value)
	if err != nil {
		return nil, err
	}

	pub, err := mldsa.NewPublicKey(params, attributes[1].Value)
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// makeMLDSAKeyPair makes an ML-DSA key pair from privKey and its public half.
// If pubHandle is not nil, it reads the public key from that object.
// Otherwise, pub must be an *mldsa.PublicKey, for example from a certificate.
func makeMLDSAKeyPair(session *pkcs11Session, privKey *pkcs11PrivateKey, pubHandle *pkcs11.ObjectHandle, pub crypto.PublicKey) (signer Signer, err error) {
	result := &pkcs11PrivateKeyMLDSA{pkcs11PrivateKey: *privKey}
	if pubHandle != nil {
		if pub, err = exportMLDSAPublicKey(session, *pubHandle); err != nil {
			return nil, err
		}
		result.pubKeyHandle = *pubHandle
	} else if _, ok := pub.(*mldsa.PublicKey); !ok {
		return nil, fmt.Errorf("%w: public key is %T, not *mldsa.PublicKey", errUnsupportedKeyType, pub)
	}

	result.pubKey = pub

	return result, nil
}

// makeMLDSAPrivateKey wraps a private key that has no public half. When the
// token exposes CKA_PUBLIC_KEY_INFO on the private key, the function reads the
// signature check key from it.
func makeMLDSAPrivateKey(session *pkcs11Session, privKey pkcs11PrivateKey) (PrivateKey, error) {
	privKey.checkKey = publicKeyFromInfo(session, privKey.handle)
	return &pkcs11PrivateKeyMLDSA{pkcs11PrivateKey: privKey}, nil
}

// newMLDSAMechanism returns the CKM_ML_DSA mechanism for opts and hedgeVariant,
// a CKH_* value. It sends the context string of an *mldsa.Options to the
// token. It returns an error that wraps errInvalidMLDSASignerOpts if opts
// selects a hash or crypto.MLDSAMu. It also returns an error if the context
// string is longer than 255 bytes.
func newMLDSAMechanism(opts crypto.SignerOpts, hedgeVariant uint) (*pkcs11.Mechanism, error) {
	var (
		err       error
		mechanism uint
		params    pkcs11.MechanismParams
		context   []byte
	)

	if opts == nil {
		opts = &mldsa.Options{}
	}

	switch opts.HashFunc() {
	case 0:
		mechanism = pkcs11.CKM_ML_DSA
		if o, ok := opts.(*mldsa.Options); ok && o != nil && o.Context != "" {
			context = []byte(o.Context)
		}
		params, err = pkcs11.NewSignAdditionalContext(hedgeVariant, context)
		if err != nil {
			return nil, err
		}
	case crypto.MLDSAMu:
		return nil, fmt.Errorf("%w: external mu not supported", errInvalidMLDSASignerOpts)
	default:
		return nil, errInvalidMLDSASignerOpts
	}

	return pkcs11.NewMechanismWithParams(mechanism, params), nil
}

// GenerateMLDSAKeyPair creates an ML-DSA key pair on the token with the
// parameter set params. The function sets CKA_ID to id. id must be non-nil.
// The supported parameter sets are ML-DSA-44, ML-DSA-65 and ML-DSA-87. The
// PKCS#11 implementation may add more restrictions.
func (c *Context) GenerateMLDSAKeyPair(id []byte, params mldsa.Parameters) (Signer, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	public, err := NewAttributeSetWithID(id)
	if err != nil {
		return nil, err
	}
	// Copy the AttributeSet to allow modifications.
	private := public.Copy()

	return c.GenerateMLDSAKeyPairWithAttributes(public, private, params)
}

// GenerateMLDSAKeyPairWithLabel creates an ML-DSA key pair on the token with
// the parameter set params. The function sets CKA_ID to id and CKA_LABEL to
// label. id and label must be non-nil. The supported parameter sets are
// ML-DSA-44, ML-DSA-65 and ML-DSA-87. The PKCS#11 implementation may add more
// restrictions.
func (c *Context) GenerateMLDSAKeyPairWithLabel(id, label []byte, params mldsa.Parameters) (Signer, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	public, err := NewAttributeSetWithIDAndLabel(id, label)
	if err != nil {
		return nil, err
	}
	// Copy the AttributeSet to allow modifications.
	private := public.Copy()

	return c.GenerateMLDSAKeyPairWithAttributes(public, private, params)
}

// GenerateMLDSAKeyPairWithAttributes creates an ML-DSA key pair on the token
// with the parameter set params. The function adds default values for the
// required attributes that public and private do not contain. When the
// function returns, public and private contain the attributes of the key pair.
// If public or private contains CKA_PARAMETER_SET, its value must match params.
// CKA_PARAMETER_SET is an attribute of the public key only, so the function
// removes it from private before it creates the key pair.
func (c *Context) GenerateMLDSAKeyPairWithAttributes(public, private AttributeSet, params mldsa.Parameters) (Signer, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	var parameterSet *pkcs11.Attribute
	switch params {
	case mldsa.MLDSA44():
		parameterSet = pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, pkcs11.CKP_ML_DSA_44)
	case mldsa.MLDSA65():
		parameterSet = pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, pkcs11.CKP_ML_DSA_65)
	case mldsa.MLDSA87():
		parameterSet = pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, pkcs11.CKP_ML_DSA_87)
	default:
		return nil, errUnsupportedMLDSAParameters
	}

	public.AddIfNotPresent([]*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_DSA),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		parameterSet,
	})
	private.AddIfNotPresent([]*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, c.defaultPrivate()),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
	})

	// Make sure that CKA_PARAMETER_SET is the same as params in the public
	// template and in the private template. CKA_PARAMETER_SET is an attribute
	// of the public key only, so this function removes it from the private
	// template after this check.
	for _, template := range []AttributeSet{public, private} {
		if attr, ok := template[pkcs11.CKA_PARAMETER_SET]; ok {
			p, err := getMLDSAParameters(attr.Value)
			if err != nil {
				return nil, err
			}
			if p != params {
				return nil, fmt.Errorf("unexpected ML-DSA parameters: CKA_PARAMETER_SET %s is not %s", p.String(), params.String())
			}
		}
	}

	private.Unset(pkcs11.CKA_PARAMETER_SET)

	var k Signer
	err := c.withObjectSession([]AttributeSet{public, private}, func(session *pkcs11Session) error {
		mech := pkcs11.NewMechanism(pkcs11.CKM_ML_DSA_KEY_PAIR_GEN, nil)
		pubHandle, privHandle, err := session.ctx.GenerateKeyPair(session.handle,
			mech,
			public.ToSlice(),
			private.ToSlice())
		if err != nil {
			return err
		}

		pub, err := exportMLDSAPublicKey(session, pubHandle)
		if err != nil {
			return destroyKeyPair(session, pubHandle, privHandle, err)
		}
		// exportMLDSAPublicKey returns a *mldsa.PublicKey. Fail closed if it
		// does not, rather than return a key pair with an unchecked public key.
		p, ok := pub.(*mldsa.PublicKey)
		if !ok {
			err = fmt.Errorf("unexpected key type: public key is %T, not *mldsa.PublicKey", pub)
			return destroyKeyPair(session, pubHandle, privHandle, err)
		}
		if p.Parameters() != params {
			err = fmt.Errorf("unexpected ML-DSA parameters: CKA_PARAMETER_SET %s is not %s", p.Parameters().String(), params.String())
			return destroyKeyPair(session, pubHandle, privHandle, err)
		}

		k = &pkcs11PrivateKeyMLDSA{
			pkcs11PrivateKey: pkcs11PrivateKey{
				pkcs11Object: pkcs11Object{
					handle:  privHandle,
					context: c,
				},
				pubKeyHandle: pubHandle,
				pubKey:       pub,
			}}
		return nil
	})

	return k, err
}

// pkcs11PrivateKeyMLDSA contains a reference to a loaded PKCS#11 ML-DSA private
// key object.
type pkcs11PrivateKeyMLDSA struct {
	pkcs11PrivateKey
}

// KeyType returns CKK_ML_DSA.
func (s *pkcs11PrivateKeyMLDSA) KeyType() uint {
	return pkcs11.CKK_ML_DSA
}

// Sign signs message with the ML-DSA key and implements crypto.Signer. As in
// crypto/mldsa, message is the full message, and opts must not select a hash.
// Sign refuses an external mu (crypto.MLDSAMu) and a pre-hashed message. A nil
// opts is the same as an empty *mldsa.Options. Sign sends the context string of
// an *mldsa.Options to the token.
//
// Sign asks the token for a hedged signature (CKH_HEDGE_PREFERRED). The token
// adds a fresh random nonce to the signature when it supports the hedged
// variant. The token makes the randomness, so Sign ignores the io.Reader. A
// token that does not support the hedged variant can use the deterministic
// variant instead. The signature then still verifies, but it does not have the
// FIPS 204 hedging. This hedging mitigates side-channel and fault-injection
// attacks on the private key. Sign cannot detect this change. To prevent it,
// use SignHedge.
//
// Sign signs the message in a single-part operation. The message can be empty.
// Before Sign returns the signature, it checks the signature length. If the
// public key is known, Sign also verifies the signature with it. If a check
// fails, Sign returns an error and no signature. The signature is the raw
// ML-DSA signature. Its size depends on the parameter set of the key.
func (s *pkcs11PrivateKeyMLDSA) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return s.sign(message, opts, pkcs11.CKH_HEDGE_PREFERRED)
}

// SignDeterministic signs message like Sign, but it requires the deterministic
// variant of ML-DSA. The same message, key and opts always give the same
// signature. SignDeterministic fails if the token does not support the
// deterministic variant.
func (s *pkcs11PrivateKeyMLDSA) SignDeterministic(message []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return s.sign(message, opts, pkcs11.CKH_DETERMINISTIC_REQUIRED)
}

// SignHedge signs message like Sign, but it requires the hedged variant of
// ML-DSA. The token adds fresh randomness to each signature. Sign only prefers
// the hedged variant, and the token can use the deterministic variant instead.
// SignHedge fails if the token does not support the hedged variant, so the FIPS
// 204 hedging is always present. This hedging mitigates side-channel and
// fault-injection attacks on the private key. Two signatures of the same
// message are different.
func (s *pkcs11PrivateKeyMLDSA) SignHedge(message []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return s.sign(message, opts, pkcs11.CKH_HEDGE_REQUIRED)
}

// sign signs message on the token with hedgeVariant, a CKH_* value. Then it
// checks the signature before it returns it.
func (s *pkcs11PrivateKeyMLDSA) sign(message []byte, opts crypto.SignerOpts, hedgeVariant uint) (signature []byte, err error) {
	mech, err := newMLDSAMechanism(opts, hedgeVariant)
	if err != nil {
		return nil, err
	}
	err = s.context.withSession(func(session *pkcs11Session) error {
		if err := session.ctx.SignInit(session.handle, mech, s.handle); err != nil {
			return fmt.Errorf("initialize ML-DSA signing: %w", err)
		}
		signature, err = opResult(session.ctx.Sign(session.handle, message))
		if err != nil {
			return fmt.Errorf("sign ML-DSA message: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	pub := s.verificationKey()
	if err := checkMLDSASignatureSize(pub, signature); err != nil {
		return nil, err
	}
	if err := checkMLDSASignature(pub, message, signature, opts); err != nil {
		return nil, err
	}

	return signature, nil
}

// checkMLDSASignatureSize checks the length of a signature the token returned.
// When the public key is known, the signature must have the size of its
// parameter set. Otherwise, it must have the size of one of the ML-DSA
// parameter sets.
func checkMLDSASignatureSize(pub crypto.PublicKey, signature []byte) error {
	if k, ok := pub.(*mldsa.PublicKey); ok {
		if want := k.Parameters().SignatureSize(); len(signature) != want {
			return fmt.Errorf("%w: token returned a %d-byte signature, want %d for %s",
				errSignatureCheck, len(signature), want, k.Parameters())
		}
		return nil
	}
	switch len(signature) {
	case mldsa.MLDSA44().SignatureSize(), mldsa.MLDSA65().SignatureSize(), mldsa.MLDSA87().SignatureSize():
		return nil
	default:
		return fmt.Errorf("%w: token returned a %d-byte signature, not an ML-DSA signature size",
			errSignatureCheck, len(signature))
	}
}

// checkMLDSASignature verifies a signature from the token before the caller
// gets it, as checkRSASignature does for RSA. If pub is not an ML-DSA public
// key, for example because the public half is unknown, it returns nil.
func checkMLDSASignature(pub crypto.PublicKey, message, signature []byte, opts crypto.SignerOpts) error {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil
	}
	var o *mldsa.Options
	if opts != nil {
		o, _ = opts.(*mldsa.Options)
	}
	if err := mldsa.Verify(k, message, signature, o); err != nil {
		return fmt.Errorf("%w: %w", errSignatureCheck, err)
	}
	return nil
}

// verifyMLDSASignature verifies sig over message with pub and an empty context.
// The pairing check uses it. It returns an error that wraps
// errUnsupportedKeyType if pub is not an *mldsa.PublicKey.
func verifyMLDSASignature(pub crypto.PublicKey, message, sig []byte) error {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: public key is %T, not *mldsa.PublicKey", errUnsupportedKeyType, pub)
	}
	return mldsa.Verify(k, message, sig, nil)
}

var _ MLDSASigner = (*pkcs11PrivateKeyMLDSA)(nil)
