// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
)

const maxHandlePerFind = 20

// errNoCkaID is returned if a private key is found which has no CKA_ID attribute
var errNoCkaID = errors.New("private key has no CKA_ID")

// errNoPublicHalf is returned if a public half cannot be found to match a given private key
var errNoPublicHalf = errors.New("could not find public key to match private key")

// errForeignKey is returned when a key created or found through one Context is handed to
// another. An object handle is only meaningful within the module that issued it; used against a
// different Context it can resolve, on that token, to an unrelated object.
var errForeignKey = errors.New("key belongs to a different Context")

// errUnsupportedKeyType is returned if a key object's CKA_KEY_TYPE is not one this package can
// represent. Enumeration functions skip such objects instead of failing, so that a single key of
// an unknown type (an ML-KEM key pair, say) does not hide every other key on the token.
var errUnsupportedKeyType = errors.New("unsupported key type")

// errAmbiguousKey is returned by a finder for a single key when more than one key matches. It
// does not pick one: which object a token lists first says nothing about which is the right one.
var errAmbiguousKey = errors.New("more than one key matches")

// onlyMatch returns the single element of result, a finder's matches for what. No match is an
// error, and so is more than one (errAmbiguousKey).
func onlyMatch[T any](result []T, what string) (T, error) {
	var none T
	switch len(result) {
	case 0:
		return none, fmt.Errorf("%s was not found or is empty", what)
	case 1:
		return result[0], nil
	default:
		return none, fmt.Errorf("%w: %s matches %d keys", errAmbiguousKey, what, len(result))
	}
}

// requirePrivateObject adds CKA_PRIVATE = true to the template of a secret or private key
// lookup, unless the caller's attributes already set CKA_PRIVATE, under the same rule as
// defaultPrivate applies to the keys crypto11 generates.
//
// Only a logged-in user can create a private object, whereas many tokens let any session create
// public ones without the PIN, secret and private keys included. Without this, a public object
// carrying the caller's CKA_ID or CKA_LABEL would be taken for the key whenever the real one is
// absent or listed after it. A Context configured with LoginNotSupported cannot see private
// objects, so there the requirement would find nothing, and is not added.
func (c *Context) requirePrivateObject(attributes AttributeSet) error {
	if !c.defaultPrivate() {
		return nil
	}
	if _, ok := attributes[pkcs11.CKA_PRIVATE]; ok {
		return nil
	}
	return attributes.Set(pkcs11.CKA_PRIVATE, true)
}

func findKeysWithAttributes(session *pkcs11Session, template []*pkcs11.Attribute) (handles []pkcs11.ObjectHandle, err error) {
	if err = session.ctx.FindObjectsInit(session.handle, template); err != nil {
		return nil, err
	}
	defer func() {
		finalErr := session.ctx.FindObjectsFinal(session.handle)
		if err == nil {
			err = finalErr
		}
	}()

	newhandles, err := session.ctx.FindObjects(session.handle, maxHandlePerFind)
	if err != nil {
		return nil, err
	}

	for len(newhandles) > 0 {
		handles = append(handles, newhandles...)

		newhandles, err = session.ctx.FindObjects(session.handle, maxHandlePerFind)
		if err != nil {
			return nil, err
		}
	}

	return handles, nil
}

// Find key objects.  For asymmetric keys this only finds one half so
// callers will call it twice. Returns nil if the key does not exist on the token.
func findKeys(session *pkcs11Session, id []byte, label []byte, keyclass *uint, keytype *uint) (handles []pkcs11.ObjectHandle, err error) {
	var template []*pkcs11.Attribute

	if keyclass != nil {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_CLASS, *keyclass))
	}
	if keytype != nil {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, *keytype))
	}
	if len(id) > 0 {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}
	if len(label) > 0 {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, label))
	}

	if handles, err = findKeysWithAttributes(session, template); err != nil {
		return nil, err
	}

	return handles, nil
}

func (c *Context) getKeyPair(session *pkcs11Session, privHandle *pkcs11.ObjectHandle) (pubHandle *pkcs11.ObjectHandle, keyType uint, priv *pkcs11PrivateKey, certificate *x509.Certificate, pub crypto.PublicKey, err error) {
	attributes := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, 0),
	}
	if attributes, err = session.ctx.GetAttributeValue(session.handle, *privHandle, attributes); err != nil {
		return nil, 0, nil, nil, nil, err
	}

	id := attributes[0].Value
	label := attributes[1].Value
	keyType = pkcs11.BytesToULong(attributes[2].Value)
	if len(id) == 0 && len(label) == 0 {
		return nil, 0, nil, nil, nil, fmt.Errorf("key id or label cannot both be empty")
	}

	// No Go type to return the key as: skip it before pairing, which would
	// make a test signature with the key for nothing.
	if keyType == pkcs11.CKK_ML_DSA && !mldsaSupported {
		return nil, 0, nil, nil, nil, fmt.Errorf("%w: %X", errUnsupportedKeyType, keyType)
	}

	// Public key objects with the private key's CKA_ID and CKA_LABEL, then those that share only
	// its CKA_ID. The search by CKA_ID alone needs an id: findKeys leaves an empty id and label
	// out of the template, so for a label-only private key it would match every public key of
	// the right type on the token.
	primary, err := findPublicKeyHandles(session, id, label, keyType)
	if err != nil {
		return nil, 0, nil, nil, nil, err
	}
	var secondary []pkcs11.ObjectHandle
	if len(id) > 0 {
		byID, err := findKeys(session, id, nil, uintPtr(pkcs11.CKO_PUBLIC_KEY), &keyType)
		if err != nil {
			return nil, 0, nil, nil, nil, err
		}
		for _, h := range byID {
			if !slices.Contains(primary, h) {
				secondary = append(secondary, h)
			}
		}
	}

	// Each candidate is checked against the private key before it is trusted; see pairing.go.
	verifier := newPairVerifier(session, *privHandle, keyType)
	candidates := func(handles []pkcs11.ObjectHandle) []*pubCandidate {
		var out []*pubCandidate
		for i := range handles {
			key, err := exportPublicKey(session, handles[i], keyType)
			if err != nil {
				// Malformed, or not a key this package represents: not this key's public half.
				continue
			}
			out = append(out, &pubCandidate{handle: &handles[i], key: key, match: verifier.check(key)})
		}
		return out
	}

	// CKA_ID is also what links a certificate to its key. Without an id there is nothing to
	// look certificates up by.
	var certs []*pubCandidate
	if len(id) > 0 {
		found, err := findCertificatesByID(session, id)
		if err != nil {
			return nil, 0, nil, nil, nil, err
		}
		for _, cert := range found {
			certs = append(certs, &pubCandidate{cert: cert, key: cert.PublicKey, match: verifier.check(cert.PublicKey)})
		}
	}

	chosen, err := selectPublicHalf(candidates(primary), candidates(secondary), certs)
	if err != nil {
		return nil, 0, nil, nil, nil, err
	}
	pubHandle, pub = chosen.handle, chosen.key

	// The certificate returned with the key pair must certify this public key, not merely carry
	// the same CKA_ID.
	for _, cert := range certs {
		if publicKeysEqual(pub, cert.key) {
			certificate = cert.cert
			break
		}
	}

	priv = &pkcs11PrivateKey{
		pkcs11Object: pkcs11Object{
			handle:  *privHandle,
			context: c,
		},
	}
	return pubHandle, keyType, priv, certificate, pub, nil
}

// findPublicKeyHandles finds the public key objects of the given type with this CKA_ID and
// CKA_LABEL.
func findPublicKeyHandles(session *pkcs11Session, id, label []byte, keyType uint) ([]pkcs11.ObjectHandle, error) {
	handles, err := findKeys(session, id, label, uintPtr(pkcs11.CKO_PUBLIC_KEY), &keyType)
	if err == nil {
		return handles, nil
	}
	var p11Err pkcs11.Error
	if len(label) > 0 || !errors.As(err, &p11Err) || p11Err != pkcs11.CKR_TEMPLATE_INCONSISTENT {
		return nil, err
	}

	// This probably means we are using a token that doesn't like us passing empty attributes in
	// a template. For instance CloudHSM cannot search for a key with CKA_LABEL="". So if the
	// private key doesn't have a label, search without one and keep the keys that have no label.
	byID, err := findKeys(session, id, nil, uintPtr(pkcs11.CKO_PUBLIC_KEY), &keyType)
	if err != nil {
		return nil, err
	}
	handles = nil
	for _, handle := range byID {
		template, err := session.ctx.GetAttributeValue(session.handle, handle,
			[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil)})
		if err != nil {
			return nil, err
		}
		if len(template[0].Value) == 0 {
			handles = append(handles, handle)
		}
	}
	return handles, nil
}

// Takes a handles to the private half of a keypair, locates the public half with the matching CKA_ID and CKA_LABEL
// values and constructs a keypair object from them both.
func (c *Context) makeKeyPair(session *pkcs11Session, privHandle *pkcs11.ObjectHandle) (signer Signer, certificate *x509.Certificate, err error) {
	pubHandle, keyType, resultPkcs11PrivateKey, certificate, pub, err := c.getKeyPair(session, privHandle)
	if err != nil {
		return nil, nil, err
	}

	switch keyType {
	case pkcs11.CKK_DSA:
		result := &pkcs11PrivateKeyDSA{pkcs11PrivateKey: *resultPkcs11PrivateKey}
		if pubHandle != nil {
			if pub, err = exportDSAPublicKey(session, *pubHandle); err != nil {
				return nil, nil, err
			}
			result.pubKeyHandle = *pubHandle
		}

		result.pubKey = pub
		return result, certificate, nil

	case pkcs11.CKK_RSA:
		result := &pkcs11PrivateKeyRSA{pkcs11PrivateKey: *resultPkcs11PrivateKey}
		if pubHandle != nil {
			if pub, err = exportRSAPublicKey(session, *pubHandle); err != nil {
				return nil, nil, err
			}
			result.pubKeyHandle = *pubHandle
		}

		result.pubKey = pub
		return result, certificate, nil

	case pkcs11.CKK_ECDSA:
		result := &pkcs11PrivateKeyECDSA{pkcs11PrivateKey: *resultPkcs11PrivateKey}
		if pubHandle != nil {
			if pub, err = exportECDSAPublicKey(session, *pubHandle); err != nil {
				return nil, nil, err
			}
			result.pubKeyHandle = *pubHandle
		}

		result.pubKey = pub
		return result, certificate, nil

	case pkcs11.CKK_EC_EDWARDS:
		if err := checkEd25519PrivateKey(session, *privHandle); err != nil {
			return nil, nil, err
		}
		result := &pkcs11PrivateKeyEd25519{pkcs11PrivateKey: *resultPkcs11PrivateKey}
		if pubHandle != nil {
			if pub, err = exportEd25519PublicKey(session, *pubHandle); err != nil {
				return nil, nil, err
			}
			result.pubKeyHandle = *pubHandle
		} else if _, ok := pub.(ed25519.PublicKey); !ok {
			return nil, nil, fmt.Errorf("%w: certificate public key is %T, not Ed25519", errUnsupportedKeyType, pub)
		}

		result.pubKey = pub
		return result, certificate, nil

	case pkcs11.CKK_ML_DSA:
		result, err := makeMLDSAKeyPair(session, resultPkcs11PrivateKey, pubHandle, pub)
		if err != nil {
			return nil, nil, err
		}
		return result, certificate, nil

	default:
		return nil, nil, fmt.Errorf("%w: %X", errUnsupportedKeyType, keyType)
	}
}

// FindKeyPair retrieves a previously created asymmetric key pair, or nil if it cannot be found.
//
// At least one of id and label must be specified.
// The public half is a public key object, or failing that a certificate, carrying the private key's CKA_ID
// (and CKA_LABEL). Any session on the token can create such objects, so each one is checked against the private
// key and one holding a different key is never used. If no public half is found, the key is not returned
// because we cannot implement crypto.Signer without the public key.
//
// The returned Signer can only sign. To decrypt with an existing key pair, use FindRSAKeyPair,
// which returns a SignerDecrypter.
func (c *Context) FindKeyPair(id []byte, label []byte) (Signer, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	result, err := c.FindKeyPairs(id, label)
	if err != nil {
		return nil, err
	}

	return onlyMatch(result, fmt.Sprintf("key pair with id=%x and label=%x", id, label))
}

// FindKeyPairs retrieves all matching asymmetric key pairs, or a nil slice if none can be found.
//
// At least one of id and label must be specified.
// The public half is a public key object, or failing that a certificate, carrying the private key's CKA_ID
// (and CKA_LABEL). Any session on the token can create such objects, so each one is checked against the private
// key and one holding a different key is never used. If no public half is found, the key is not returned
// because we cannot implement crypto.Signer without the public key.
//
// The returned Signers can only sign. To decrypt with existing key pairs, use FindRSAKeyPairs,
// which returns SignerDecrypters.
func (c *Context) FindKeyPairs(id []byte, label []byte) (signer []Signer, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	if len(id) == 0 && len(label) == 0 {
		return nil, errors.New("id and label cannot both be empty")
	}

	attributes := NewAttributeSet()

	if len(id) > 0 {
		err = attributes.Set(pkcs11.CKA_ID, id)
		if err != nil {
			return nil, err
		}
	}
	if len(label) > 0 {
		err = attributes.Set(pkcs11.CKA_LABEL, label)
		if err != nil {
			return nil, err
		}
	}

	return c.FindKeyPairsWithAttributes(attributes)
}

// FindKeyPairWithAttributes retrieves a previously created asymmetric key pair, or nil if it cannot be found.
// The given attributes are matched against the private half only. Then the public half with a matching CKA_ID
// and CKA_LABEL values is found.
//
// The public half is a public key object, or failing that a certificate, carrying the private key's CKA_ID
// (and CKA_LABEL). Any session on the token can create such objects, so each one is checked against the private
// key and one holding a different key is never used. If no public half is found, the key is not returned
// because we cannot implement crypto.Signer without the public key.
func (c *Context) FindKeyPairWithAttributes(attributes AttributeSet) (Signer, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	result, err := c.FindKeyPairsWithAttributes(attributes)
	if err != nil {
		return nil, err
	}

	return onlyMatch(result, fmt.Sprintf("key pair with attributes=%v", attributes))
}

// FindKeyPairsWithAttributes retrieves previously created asymmetric key pairs, or nil if none can be found.
// The given attributes are matched against the private half only. Then the public half with a matching CKA_ID
// and CKA_LABEL values is found.
//
// The public half is a public key object, or failing that a certificate, carrying the private key's CKA_ID
// (and CKA_LABEL). Any session on the token can create such objects, so each one is checked against the private
// key and one holding a different key is never used. If no public half is found, the key is not returned
// because we cannot implement crypto.Signer without the public key.
// Keys whose type this package cannot represent as a Signer (ML-KEM key pairs, for example) are skipped.
//
// The returned Signers can only sign. To decrypt with existing key pairs, use
// FindRSAKeyPairsWithAttributes, which returns SignerDecrypters.
func (c *Context) FindKeyPairsWithAttributes(attributes AttributeSet) (signer []Signer, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	var keys []Signer

	if _, ok := attributes[pkcs11.CKA_CLASS]; ok {
		return nil, errors.New("keypair attribute set must not contain CkaClass")
	}

	err = c.withSession(func(session *pkcs11Session) error {
		// Add the private key class to the template to find the private half
		privAttributes := attributes.Copy()
		err = privAttributes.Set(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY)
		if err != nil {
			return err
		}
		if err := c.requirePrivateObject(privAttributes); err != nil {
			return err
		}

		privHandles, err := findKeysWithAttributes(session, privAttributes.ToSlice())
		if err != nil {
			return err
		}

		for _, privHandle := range privHandles {
			k, _, err := c.makeKeyPair(session, &privHandle)

			if errors.Is(err, errNoCkaID) || errors.Is(err, errNoPublicHalf) ||
				errors.Is(err, errUnsupportedKeyType) {
				continue
			}
			if err != nil {
				return err
			}

			keys = append(keys, k)
		}

		return nil
	})

	if err != nil {
		return nil, err
	}

	return keys, nil
}

// FindAllKeyPairs retrieves all existing asymmetric key pairs, or a nil slice if none can be found.
//
// If a private key is found, but the corresponding public key is not, the key is not returned because we cannot
// implement crypto.Signer without the public key.
// Keys whose type this package cannot represent as a Signer (ML-KEM key pairs, for example) are skipped.
//
// The returned Signers can only sign. For every key pair on the token that can also decrypt, use
// FindAllRSAKeyPairs, which returns SignerDecrypters.
func (c *Context) FindAllKeyPairs() ([]Signer, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	return c.FindKeyPairsWithAttributes(NewAttributeSet())
}

// Public returns the public half of a private key.
//
// This partially implements the go.crypto.Signer and go.crypto.Decrypter interfaces for
// pkcs11PrivateKey. (The remains of the implementation is in the
// key-specific types.)
func (k pkcs11PrivateKey) Public() crypto.PublicKey {
	return k.pubKey
}

// FindKey retrieves a previously created symmetric key, or nil if it cannot be found.
//
// Either (but not both) of id and label may be nil, in which case they are ignored.
func (c *Context) FindKey(id []byte, label []byte) (*SecretKey, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	result, err := c.FindKeys(id, label)
	if err != nil {
		return nil, err
	}

	return onlyMatch(result, fmt.Sprintf("key with id=%x and label=%x", id, label))
}

// FindKeys retrieves all matching symmetric keys, or a nil slice if none can be found.
//
// At least one of id and label must be specified.
func (c *Context) FindKeys(id []byte, label []byte) (key []*SecretKey, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	if len(id) == 0 && len(label) == 0 {
		return nil, errors.New("id and label cannot both be empty")
	}

	attributes := NewAttributeSet()

	if len(id) > 0 {
		err = attributes.Set(pkcs11.CKA_ID, id)
		if err != nil {
			return nil, err
		}
	}
	if len(label) > 0 {
		err = attributes.Set(pkcs11.CKA_LABEL, label)
		if err != nil {
			return nil, err
		}
	}

	return c.FindKeysWithAttributes(attributes)
}

// FindKeyWithAttributes retrieves a previously created symmetric key, or nil if it cannot be found.
func (c *Context) FindKeyWithAttributes(attributes AttributeSet) (*SecretKey, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	result, err := c.FindKeysWithAttributes(attributes)
	if err != nil {
		return nil, err
	}

	return onlyMatch(result, fmt.Sprintf("key with attributes=%v", attributes))
}

// FindKeysWithAttributes retrieves previously created symmetric keys, or a nil slice if none can be found.
// Keys of a type this package has no Cipher for are skipped.
func (c *Context) FindKeysWithAttributes(attributes AttributeSet) ([]*SecretKey, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	var keys []*SecretKey

	if _, ok := attributes[pkcs11.CKA_CLASS]; ok {
		return nil, errors.New("key attribute set must not contain CkaClass")
	}

	err := c.withSession(func(session *pkcs11Session) error {
		// Add the private key class to the template to find the private half
		privAttributes := attributes.Copy()
		err := privAttributes.Set(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY)
		if err != nil {
			return err
		}
		if err := c.requirePrivateObject(privAttributes); err != nil {
			return err
		}

		privHandles, err := findKeysWithAttributes(session, privAttributes.ToSlice())
		if err != nil {
			return err
		}

		for _, privHandle := range privHandles {
			attributes := []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, 0),
			}
			if attributes, err = session.ctx.GetAttributeValue(session.handle, privHandle, attributes); err != nil {
				return err
			}
			keyType := pkcs11.BytesToULong(attributes[0].Value)

			cipher, ok := Ciphers[int(keyType)]
			if !ok {
				// Not a cipher we can represent; skip it rather than hiding every other key.
				continue
			}

			keys = append(keys, &SecretKey{pkcs11Object{privHandle, c}, cipher})
		}

		return nil
	})

	if err != nil {
		return nil, err
	}
	return keys, nil
}

// FindAllKeys retrieves all existing symmetric keys, or a nil slice if none can be found.
func (c *Context) FindAllKeys() ([]*SecretKey, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	return c.FindKeysWithAttributes(NewAttributeSet())
}

// Takes a handles to the private half of a keypair.
func (c *Context) makePrivateKey(session *pkcs11Session, privHandle *pkcs11.ObjectHandle) (signer PrivateKey, err error) {
	attributes := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, 0),
	}
	if attributes, err = session.ctx.GetAttributeValue(session.handle, *privHandle, attributes); err != nil {
		return nil, err
	}
	keyType := pkcs11.BytesToULong(attributes[0].Value)

	resultPkcs11PrivateKey := pkcs11PrivateKey{
		pkcs11Object: pkcs11Object{
			handle:  *privHandle,
			context: c,
		},
	}

	switch keyType {
	case pkcs11.CKK_DSA:
		result := &pkcs11PrivateKeyDSA{pkcs11PrivateKey: resultPkcs11PrivateKey}
		return result, nil

	case pkcs11.CKK_RSA:
		resultPkcs11PrivateKey.checkKey = rsaCheckKey(session, *privHandle)
		result := &pkcs11PrivateKeyRSA{pkcs11PrivateKey: resultPkcs11PrivateKey}
		return result, nil

	case pkcs11.CKK_ECDSA:
		resultPkcs11PrivateKey.checkKey = publicKeyFromInfo(session, *privHandle)
		result := &pkcs11PrivateKeyECDSA{pkcs11PrivateKey: resultPkcs11PrivateKey}
		return result, nil

	case pkcs11.CKK_EC_EDWARDS:
		if err := checkEd25519PrivateKey(session, *privHandle); err != nil {
			return nil, err
		}
		resultPkcs11PrivateKey.checkKey = publicKeyFromInfo(session, *privHandle)
		result := &pkcs11PrivateKeyEd25519{pkcs11PrivateKey: resultPkcs11PrivateKey}
		return result, nil
	case pkcs11.CKK_ML_DSA:
		return makeMLDSAPrivateKey(session, resultPkcs11PrivateKey)
	default:
		return nil, fmt.Errorf("%w: %X", errUnsupportedKeyType, keyType)
	}
}

// FindPrivateKey retrieves a previously created asymmetric private key, or nil if it cannot be found.
//
// At least one of id and label must be specified.
func (c *Context) FindPrivateKey(id []byte, label []byte) (PrivateKey, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	result, err := c.FindPrivateKeys(id, label)
	if err != nil {
		return nil, err
	}

	return onlyMatch(result, fmt.Sprintf("private key with id=%x and label=%x", id, label))
}

// FindPrivateKeys retrieves all matching asymmetric private keys, or a nil slice if none can be found.
//
// At least one of id and label must be specified.
func (c *Context) FindPrivateKeys(id []byte, label []byte) (signer []PrivateKey, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	if len(id) == 0 && len(label) == 0 {
		return nil, errors.New("id and label cannot both be empty")
	}

	attributes := NewAttributeSet()

	if len(id) > 0 {
		err = attributes.Set(pkcs11.CKA_ID, id)
		if err != nil {
			return nil, err
		}
	}
	if len(label) > 0 {
		err = attributes.Set(pkcs11.CKA_LABEL, label)
		if err != nil {
			return nil, err
		}
	}

	return c.FindPrivateKeysWithAttributes(attributes)
}

// FindPrivateKeyWithAttributes retrieves a previously created asymmetric private keys, or nil if it cannot be found.
// The given attributes are matched against the private half only.
func (c *Context) FindPrivateKeyWithAttributes(attributes AttributeSet) (PrivateKey, error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	result, err := c.FindPrivateKeysWithAttributes(attributes)
	if err != nil {
		return nil, err
	}

	return onlyMatch(result, fmt.Sprintf("private key with attributes=%v", attributes))
}

// FindPrivateKeysWithAttributes retrieves previously created asymmetric private keys, or nil if none can be found.
// The given attributes are matched against the private half only.
// Keys whose type this package cannot represent as a PrivateKey (ML-KEM keys, for example) are skipped.
func (c *Context) FindPrivateKeysWithAttributes(attributes AttributeSet) (signer []PrivateKey, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	var keys []PrivateKey

	if _, ok := attributes[pkcs11.CKA_CLASS]; ok {
		return nil, errors.New("keypair attribute set must not contain CkaClass")
	}

	err = c.withSession(func(session *pkcs11Session) error {
		// Add the private key class to the template to find the private half
		privAttributes := attributes.Copy()
		err = privAttributes.Set(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY)
		if err != nil {
			return err
		}
		if err := c.requirePrivateObject(privAttributes); err != nil {
			return err
		}

		privHandles, err := findKeysWithAttributes(session, privAttributes.ToSlice())
		if err != nil {
			return err
		}

		for _, privHandle := range privHandles {
			k, err := c.makePrivateKey(session, &privHandle)
			if errors.Is(err, errUnsupportedKeyType) {
				continue
			}
			if err != nil {
				return err
			}

			keys = append(keys, k)
		}

		return nil
	})

	if err != nil {
		return nil, err
	}

	return keys, nil
}

func uintPtr(i uint) *uint { return &i }

func (c *Context) getAttributes(handle pkcs11.ObjectHandle, attributes []AttributeType) (a AttributeSet, err error) {
	values := NewAttributeSet()

	err = c.withSession(func(session *pkcs11Session) error {
		attrs := make([]*pkcs11.Attribute, 0, len(attributes))
		for _, a := range attributes {
			attrs = append(attrs, pkcs11.NewAttribute(a, nil))
		}

		p11values, err := session.ctx.GetAttributeValue(session.handle, handle, attrs)
		if err != nil {
			return err
		}

		values.AddIfNotPresent(p11values)

		return nil
	})

	return values, err
}

// GetAttributes gets the values of the specified attributes on the given key or keypair.
// If the key is asymmetric, then the attributes are retrieved from the private half.
//
// If the object is not a crypto11 key or keypair then an error is returned.
func (c *Context) GetAttributes(key interface{}, attributes []AttributeType) (a AttributeSet, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	var handle pkcs11.ObjectHandle
	var owner *Context

	switch k := (key).(type) {
	case *pkcs11PrivateKeyDSA:
		handle, owner = k.handle, k.context
	case *pkcs11PrivateKeyRSA:
		handle, owner = k.handle, k.context
	case *pkcs11PrivateKeyECDSA:
		handle, owner = k.handle, k.context
	case *pkcs11PrivateKeyEd25519:
		handle, owner = k.handle, k.context
	case *pkcs11PrivateKeyMLDSA:
		handle, owner = k.handle, k.context
	case *pkcs11MLKEMKeyPair:
		handle, owner = k.handle, k.context
	case *SecretKey:
		handle, owner = k.handle, k.context
	default:
		return nil, errors.New("not a PKCS#11 key")
	}
	if owner != c {
		return nil, errForeignKey
	}

	return c.getAttributes(handle, attributes)
}

// GetAttribute gets the value of the specified attribute on the given key or keypair.
// If the key is asymmetric, then the attribute is retrieved from the private half.
//
// If the object is not a crypto11 key or keypair then an error is returned.
func (c *Context) GetAttribute(key interface{}, attribute AttributeType) (a *Attribute, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	set, err := c.GetAttributes(key, []AttributeType{attribute})
	if err != nil {
		return nil, err
	}

	return set[attribute], nil
}

// GetPubAttributes gets the values of the specified attributes on the public half of the given keypair.
//
// If the object is not a crypto11 keypair then an error is returned.
func (c *Context) GetPubAttributes(key interface{}, attributes []AttributeType) (a AttributeSet, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	var handle pkcs11.ObjectHandle
	var owner *Context

	switch k := (key).(type) {
	case *pkcs11PrivateKeyDSA:
		handle, owner = k.pubKeyHandle, k.context
	case *pkcs11PrivateKeyRSA:
		handle, owner = k.pubKeyHandle, k.context
	case *pkcs11PrivateKeyECDSA:
		handle, owner = k.pubKeyHandle, k.context
	case *pkcs11PrivateKeyEd25519:
		handle, owner = k.pubKeyHandle, k.context
	case *pkcs11PrivateKeyMLDSA:
		handle, owner = k.pubKeyHandle, k.context
	case *pkcs11MLKEMKeyPair:
		handle, owner = k.pubKeyHandle, k.context
	default:
		return nil, errors.New("not an asymmetric PKCS#11 key")
	}
	if owner != c {
		return nil, errForeignKey
	}

	return c.getAttributes(handle, attributes)
}

// GetPubAttribute gets the value of the specified attribute on the public half of the given key.
//
// If the object is not a crypto11 keypair then an error is returned.
func (c *Context) GetPubAttribute(key interface{}, attribute AttributeType) (a *Attribute, err error) {
	if c.closed.Get() {
		return nil, errClosed
	}

	set, err := c.GetPubAttributes(key, []AttributeType{attribute})
	if err != nil {
		return nil, err
	}

	return set[attribute], nil
}
