// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
)

// MLKEMParameterSet identifies an ML-KEM security level as defined in FIPS 203.
type MLKEMParameterSet = uint

// ML-KEM parameter set constants (PKCS#11 v3.2 CKP_ML_KEM_*).
const (
	MLKEM512  MLKEMParameterSet = pkcs11.CKP_ML_KEM_512
	MLKEM768  MLKEMParameterSet = pkcs11.CKP_ML_KEM_768
	MLKEM1024 MLKEMParameterSet = pkcs11.CKP_ML_KEM_1024
)

// pkcs11MLKEMKeyPair holds PKCS#11 object handles for an ML-KEM key pair.
// The embedded pkcs11Object.handle is the private key; pubKeyHandle is the public key.
type pkcs11MLKEMKeyPair struct {
	pkcs11Object
	pubKeyHandle pkcs11.ObjectHandle
	paramSet     MLKEMParameterSet
}

type pkcs11MLKEMEncapsulatorKey struct {
	pkcs11Object
}

// MLKEMSharedSecret wraps a PKCS#11 object handle for a KEM-derived shared secret key.
// The object is created on the token by Encapsulate or Decapsulate.
type MLKEMSharedSecret struct {
	pkcs11Object
}

// Bytes extracts the raw shared secret value from the token.
// The key must have been created with CKA_SENSITIVE = false and CKA_EXTRACTABLE = true in the
// shared secret template. By default it is sensitive and not extractable.
//
// Security note: extracting the shared secret pulls sensitive key material out
// of the HSM into ordinary (garbage-collected, swappable) process memory, which
// defeats the protection the HSM provides. Prefer keeping the derived key on the
// token and using its handle for subsequent operations. If you must extract,
// wipe the returned slice (pkcs11.Wipe) as soon as you are done with it.
func (s *MLKEMSharedSecret) Bytes() ([]byte, error) {
	var raw []byte
	err := s.context.withSession(func(session *pkcs11Session) error {
		attrs, err := session.ctx.GetAttributeValue(session.handle, s.handle,
			[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)})
		if err != nil {
			return err
		}
		if len(attrs) == 0 || len(attrs[0].Value) == 0 {
			// The token returned no value — typically because the key is
			// sensitive / non-extractable. Surface a clear error instead of
			// indexing into an empty result or returning a silent empty secret.
			// A zero-length value counts: an empty "secret" fed to a KDF is a
			// publicly known input, not a KEM result.
			return fmt.Errorf("shared secret value is unavailable (key not extractable?)")
		}
		// Hand the caller its own copy and clear the binding's, which it has
		// no way to reach; the documented pkcs11.Wipe on the returned slice
		// would otherwise leave this second copy for the garbage collector.
		raw = append([]byte(nil), attrs[0].Value...)
		pkcs11.Wipe(attrs[0].Value)
		return nil
	})
	return raw, err
}

// AsSecretKey returns a [SecretKey] wrapper around the same token object.
// It does not copy the key or change its attributes, so the key can be used
// for supported token operations even when it is sensitive or non-extractable.
// It returns an error if the key type is not supported.
func (s *MLKEMSharedSecret) AsSecretKey() (*SecretKey, error) {
	var key *SecretKey
	err := s.context.withSession(func(session *pkcs11Session) error {
		attrs, err := session.ctx.GetAttributeValue(session.handle, s.handle,
			[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, 0)})
		if err != nil {
			return err
		}

		if len(attrs) == 0 || len(attrs[0].Value) == 0 {
			return fmt.Errorf("key type attribute is unavailable")
		}
		keyType := pkcs11.BytesToULong(attrs[0].Value)

		cipher, ok := Ciphers[int(keyType)]
		if !ok {
			return fmt.Errorf("unsupported key type")
		}

		key = &SecretKey{
			pkcs11Object: pkcs11Object{handle: s.handle, context: s.context},
			Cipher:       cipher,
		}

		return nil
	})

	return key, err
}

// MLKEMEncapsulator is an ML-KEM public key capable of encapsulating a shared secret.
type MLKEMEncapsulator interface {
	// Encapsulate generates a fresh shared secret, encapsulates it with the public key, and
	// derives a new key object on the token using sharedSecretAttrs as the template.
	// The returned ciphertext must be transmitted to the holder of the matching private key.
	// Unless the template says otherwise, the derived key is sensitive, not extractable and
	// private.
	Encapsulate(sharedSecretAttrs AttributeSet) (ciphertext []byte, sharedSecret *MLKEMSharedSecret, err error)

	// ParameterSet returns the ML-KEM security level (MLKEM512, MLKEM768, or MLKEM1024).
	ParameterSet() MLKEMParameterSet

	// Delete removes the public key object from the token.
	Delete() error
}

// MLKEMDecapsulator is an ML-KEM private key capable of recovering a shared secret from a ciphertext.
type MLKEMDecapsulator interface {
	// Encapsulator returns the public key corresponding to this private key.
	Encapsulator() Encapsulator

	// Decapsulate recovers the shared secret from a ciphertext produced by the matching
	// encapsulator, deriving a new key object on the token using sharedSecretAttrs as the template.
	// Unless the template says otherwise, the derived key is sensitive, not extractable and
	// private.
	Decapsulate(ciphertext []byte, sharedSecretAttrs AttributeSet) (*MLKEMSharedSecret, error)

	// ParameterSet returns the ML-KEM security level (MLKEM512, MLKEM768, or MLKEM1024).
	ParameterSet() MLKEMParameterSet

	// Delete removes the private key object from the token.
	Delete() error
}

// MLKEMKeyPair is a full ML-KEM key pair supporting both encapsulation and decapsulation.
type MLKEMKeyPair interface {
	MLKEMEncapsulator
	MLKEMDecapsulator
}

// Bytes returns the raw encoding of the ML-KEM public key.
// The token must allow reading the public-key value.
func (k *pkcs11MLKEMEncapsulatorKey) Bytes() ([]byte, error) {
	var raw []byte
	err := k.context.withSession(func(session *pkcs11Session) error {
		attrs, err := session.ctx.GetAttributeValue(session.handle, k.handle,
			[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)})
		if err != nil {
			return err
		}
		if len(attrs) == 0 || len(attrs[0].Value) == 0 {
			return fmt.Errorf("ML-KEM public key value is unavailable")
		}
		raw = append([]byte(nil), attrs[0].Value...)
		return nil
	})
	return raw, err
}

// Encapsulate performs ML-KEM encapsulation with this public key using
// PKCS#11 v3.2 C_EncapsulateKey. sharedSecretAttrs defines the derived key
// (for example, an AES key with CKA_VALUE_LEN set to 32).
//
// The derived key remains on the token and is returned as a [SecretKey].
func (k *pkcs11MLKEMEncapsulatorKey) Encapsulate(sharedSecretAttrs AttributeSet) ([]byte, *SecretKey, error) {
	attr, ok := sharedSecretAttrs[pkcs11.CKA_KEY_TYPE]
	if !ok {
		return nil, nil, fmt.Errorf("sharedSecretAttrs missing CKA_KEY_TYPE")
	}
	keyType := pkcs11.BytesToULong(attr.Value)

	cipher, ok := Ciphers[int(keyType)]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported key type")
	}

	ciphertext, ss, err := encapsulateMLKEM(k.context, k.handle, 0, sharedSecretAttrs)
	if err != nil {
		return nil, nil, err
	}
	key := &SecretKey{
		pkcs11Object: pkcs11Object{handle: ss.handle, context: k.context},
		Cipher:       cipher,
	}

	return ciphertext, key, err
}

// Encapsulator returns the public key of this ML-KEM key pair.
func (k *pkcs11MLKEMKeyPair) Encapsulator() Encapsulator {
	return &pkcs11MLKEMEncapsulatorKey{
		pkcs11Object: pkcs11Object{context: k.context, handle: k.pubKeyHandle},
	}
}

// Delete destroys both the private and public key objects on the token.
func (k *pkcs11MLKEMKeyPair) Delete() error {
	if err := k.pkcs11Object.Delete(); err != nil {
		return err
	}
	err := k.context.withSession(func(session *pkcs11Session) error {
		if err := session.ctx.DestroyObject(session.handle, k.pubKeyHandle); err != nil {
			return fmt.Errorf("failed to destroy ML-KEM public key: %w", err)
		}
		return nil
	})
	if err == nil {
		k.pubKeyHandle = pkcs11.CK_INVALID_HANDLE
	}
	return err
}

// ParameterSet returns the ML-KEM security level for this key pair.
func (k *pkcs11MLKEMKeyPair) ParameterSet() MLKEMParameterSet {
	return k.paramSet
}

// Encapsulate performs ML-KEM encapsulation using the public key (PKCS#11 v3.2 C_EncapsulateKey).
// sharedSecretAttrs must describe the desired derived key (e.g. CKK_AES, CKA_VALUE_LEN = 32).
func (k *pkcs11MLKEMKeyPair) Encapsulate(sharedSecretAttrs AttributeSet) ([]byte, *MLKEMSharedSecret, error) {
	return encapsulateMLKEM(k.context, k.pubKeyHandle, k.paramSet, sharedSecretAttrs)
}

// encapsulateMLKEM is shared by both Encapsulate entry points so they apply
// the same shared-secret template defaults.
func encapsulateMLKEM(context *Context, pubKeyHandle pkcs11.ObjectHandle, paramSet MLKEMParameterSet, sharedSecretAttrs AttributeSet) ([]byte, *MLKEMSharedSecret, error) {
	var ciphertext []byte
	var ss *MLKEMSharedSecret
	err := context.withSession(func(session *pkcs11Session) error {
		mech := pkcs11.NewMechanism(pkcs11.CKM_ML_KEM, nil)
		ct, ssHandle, err := session.ctx.EncapsulateKey(
			session.handle, mech, pubKeyHandle, context.sharedSecretTemplate(sharedSecretAttrs))
		if err != nil {
			return err
		}
		if err := checkMLKEMCiphertext(paramSet, ct); err != nil {
			_ = session.ctx.DestroyObject(session.handle, ssHandle)
			return err
		}
		ciphertext = ct
		ss = &MLKEMSharedSecret{pkcs11Object{handle: ssHandle, context: context}}
		return nil
	})
	return ciphertext, ss, err
}

// Decapsulate performs ML-KEM decapsulation using the private key (PKCS#11 v3.2 C_DecapsulateKey).
// sharedSecretAttrs should match the template used during encapsulation. A ciphertext whose length
// is not the one the key's parameter set fixes is refused before it reaches the token, where some
// modules answer it with CKR_GENERAL_ERROR, which costs the pooled session and any session
// objects on it.
func (k *pkcs11MLKEMKeyPair) Decapsulate(ciphertext []byte, sharedSecretAttrs AttributeSet) (*MLKEMSharedSecret, error) {
	if err := checkMLKEMCiphertext(k.paramSet, ciphertext); err != nil {
		return nil, err
	}
	var ss *MLKEMSharedSecret
	err := k.context.withSession(func(session *pkcs11Session) error {
		mech := pkcs11.NewMechanism(pkcs11.CKM_ML_KEM, nil)
		ssHandle, err := session.ctx.DecapsulateKey(
			session.handle, mech, k.handle, k.context.sharedSecretTemplate(sharedSecretAttrs), ciphertext)
		if err != nil {
			return err
		}
		ss = &MLKEMSharedSecret{pkcs11Object{handle: ssHandle, context: k.context}}
		return nil
	})
	return ss, err
}

// sharedSecretTemplate returns attrs with secure defaults for the attributes it leaves out: the
// shared-secret key is sensitive, not extractable and, where the token supports login, private,
// as GenerateSecretKey makes its keys. Without them the key would take the token's defaults,
// which are often readable and exportable. attrs is not modified.
func (c *Context) sharedSecretTemplate(attrs AttributeSet) []*pkcs11.Attribute {
	template := attrs.Copy()
	template.AddIfNotPresent([]*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, c.defaultPrivate()),
	})
	return template.ToSlice()
}

// GenerateMLKEMKeyPair creates an ML-KEM key pair on the token. The id parameter is used to
// set CKA_ID and must be non-nil.
func (c *Context) GenerateMLKEMKeyPair(id []byte, paramSet MLKEMParameterSet) (MLKEMKeyPair, error) {
	if c.closed.Get() {
		return nil, errClosed
	}
	public, err := NewAttributeSetWithID(id)
	if err != nil {
		return nil, err
	}
	private := public.Copy()
	return c.GenerateMLKEMKeyPairWithAttributes(public, private, paramSet)
}

// GenerateMLKEMKeyPairWithLabel creates an ML-KEM key pair on the token. The id and label
// parameters are used to set CKA_ID and CKA_LABEL respectively and must be non-nil.
func (c *Context) GenerateMLKEMKeyPairWithLabel(id, label []byte, paramSet MLKEMParameterSet) (MLKEMKeyPair, error) {
	if c.closed.Get() {
		return nil, errClosed
	}
	public, err := NewAttributeSetWithIDAndLabel(id, label)
	if err != nil {
		return nil, err
	}
	private := public.Copy()
	return c.GenerateMLKEMKeyPairWithAttributes(public, private, paramSet)
}

// errMLKEMCiphertextLength is returned for an ML-KEM ciphertext whose length is not the one
// FIPS 203 fixes for the key's parameter set.
var errMLKEMCiphertextLength = errors.New("crypto11: ML-KEM ciphertext has the wrong length for the key's parameter set")

// mlkemCiphertextSize returns the ciphertext length FIPS 203 fixes for parameter set p, and
// false for a parameter set it does not define.
func mlkemCiphertextSize(p MLKEMParameterSet) (int, bool) {
	switch p {
	case MLKEM512:
		return 768, true
	case MLKEM768:
		return 1088, true
	case MLKEM1024:
		return 1568, true
	}
	return 0, false
}

// checkMLKEMCiphertext checks that ciphertext has the length the key's parameter set fixes. A key
// whose parameter set is unknown is left to the token.
func checkMLKEMCiphertext(paramSet MLKEMParameterSet, ciphertext []byte) error {
	if size, ok := mlkemCiphertextSize(paramSet); ok && len(ciphertext) != size {
		return fmt.Errorf("%w: %d bytes, want %d", errMLKEMCiphertextLength, len(ciphertext), size)
	}
	return nil
}

// validMLKEMParameterSet reports whether p is one of the three FIPS 203 levels.
func validMLKEMParameterSet(p MLKEMParameterSet) bool {
	return p == MLKEM512 || p == MLKEM768 || p == MLKEM1024
}

// GenerateMLKEMKeyPairWithAttributes generates an ML-KEM key pair on the token. After this
// function returns, public and private will contain the attributes applied to the key pair.
// If required attributes are missing they will be set to a default value.
func (c *Context) GenerateMLKEMKeyPairWithAttributes(public, private AttributeSet, paramSet MLKEMParameterSet) (MLKEMKeyPair, error) {
	if c.closed.Get() {
		return nil, errClosed
	}
	if !validMLKEMParameterSet(paramSet) {
		return nil, fmt.Errorf("invalid ML-KEM parameter set %#x (expected MLKEM512, MLKEM768 or MLKEM1024)", paramSet)
	}
	// AddIfNotPresent below leaves a CKA_PARAMETER_SET already in a template
	// alone, so the token would generate at that level while the returned key
	// pair reported paramSet. There is one effective level; both inputs have
	// to agree on it.
	for _, template := range []AttributeSet{public, private} {
		if attr, ok := template[pkcs11.CKA_PARAMETER_SET]; ok && pkcs11.BytesToULong(attr.Value) != paramSet {
			return nil, fmt.Errorf("template CKA_PARAMETER_SET %#x conflicts with requested parameter set %#x",
				pkcs11.BytesToULong(attr.Value), paramSet)
		}
	}
	// CKA_PARAMETER_SET is a public-key attribute: the token derives the private
	// key's parameter set from the public key. SoftHSMv2 marks it ck4 on the
	// private ML-KEM object ("MUST not be specified when generated") and rejects
	// a private template that carries it with CKR_ATTRIBUTE_READ_ONLY, so drop it
	// from the private template even when the caller supplied it.
	private.Unset(pkcs11.CKA_PARAMETER_SET)
	var k MLKEMKeyPair
	err := c.withObjectSession([]AttributeSet{public, private}, func(session *pkcs11Session) error {
		public.AddIfNotPresent([]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_KEM),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_ENCAPSULATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, paramSet),
		})
		private.AddIfNotPresent([]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, c.defaultPrivate()),
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
			pkcs11.NewAttribute(pkcs11.CKA_DECAPSULATE, true),
		})
		mech := pkcs11.NewMechanism(pkcs11.CKM_ML_KEM_KEY_PAIR_GEN, nil)
		pubHandle, privHandle, err := session.ctx.GenerateKeyPair(
			session.handle, mech, public.ToSlice(), private.ToSlice())
		if err != nil {
			return err
		}
		k = &pkcs11MLKEMKeyPair{
			pkcs11Object: pkcs11Object{handle: privHandle, context: c},
			pubKeyHandle: pubHandle,
			paramSet:     paramSet,
		}
		return nil
	})
	return k, err
}

// makeMLKEMKeyPair reconstructs an MLKEMKeyPair from a private key handle by locating the
// matching public key on the token via CKA_ID / CKA_LABEL.
//
// Those attributes only select candidates. A public key found by them could have been created by
// anyone with a session on the token, and encapsulating to it would hand the shared secret to
// whoever holds its private half, so a candidate is used only once it has been verified against
// the private key (see mlkemPairVerifier). Unlike a signer, whose public key is only reported, an
// ML-KEM public key is used to encrypt, so a candidate that cannot be verified is never used.
func (c *Context) makeMLKEMKeyPair(session *pkcs11Session, privHandle *pkcs11.ObjectHandle) (MLKEMKeyPair, error) {
	attrs, err := session.ctx.GetAttributeValue(session.handle, *privHandle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil),
		pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, nil),
	})
	if err != nil {
		return nil, err
	}
	id := attrs[0].Value
	label := attrs[1].Value
	var paramSet MLKEMParameterSet
	if len(attrs[2].Value) > 0 {
		paramSet = pkcs11.BytesToULong(attrs[2].Value)
	}

	if len(id) == 0 && len(label) == 0 {
		return nil, errNoCkaID
	}

	// Public keys with the private key's CKA_ID and CKA_LABEL, then those that share only its
	// CKA_ID. As for signers, the search by CKA_ID alone needs an id, or it would match every
	// ML-KEM public key on the token.
	keyType := uint(pkcs11.CKK_ML_KEM)
	primary, err := findPublicKeyHandles(session, id, label, keyType)
	if err != nil {
		return nil, err
	}
	var secondary []pkcs11.ObjectHandle
	if len(id) > 0 {
		byID, err := findKeys(session, id, nil, uintPtr(pkcs11.CKO_PUBLIC_KEY), &keyType)
		if err != nil {
			return nil, err
		}
		for _, h := range byID {
			if !slices.Contains(primary, h) {
				secondary = append(secondary, h)
			}
		}
	}

	verifier := newMLKEMPairVerifier(session, *privHandle)
	var chosen *pkcs11.ObjectHandle
	var chosenParamSet MLKEMParameterSet
	for _, handles := range [][]pkcs11.ObjectHandle{primary, secondary} {
		for i := range handles {
			values := readAttributes(session, handles[i], pkcs11.CKA_VALUE, pkcs11.CKA_PARAMETER_SET)
			if len(values[0]) == 0 || len(values[1]) == 0 {
				continue
			}
			candidateSet := pkcs11.BytesToULong(values[1])
			if !validMLKEMParameterSet(candidateSet) || (paramSet != 0 && candidateSet != paramSet) {
				continue
			}
			if verifier.check(handles[i], values[0]) == pairVerified {
				chosen, chosenParamSet = &handles[i], candidateSet
				break
			}
		}
		if chosen != nil {
			break
		}
	}
	if chosen == nil {
		return nil, errNoPublicHalf
	}

	return &pkcs11MLKEMKeyPair{
		pkcs11Object: pkcs11Object{handle: *privHandle, context: c},
		pubKeyHandle: *chosen,
		paramSet:     chosenParamSet,
	}, nil
}

// mlkemPairVerifier checks candidate ML-KEM public keys against a private key.
type mlkemPairVerifier struct {
	session *pkcs11Session
	priv    pkcs11.ObjectHandle

	// info is the encapsulation key from the private key's CKA_PUBLIC_KEY_INFO, when present.
	info []byte
	// canProbe is set when the private key may decapsulate.
	canProbe bool
}

func newMLKEMPairVerifier(session *pkcs11Session, priv pkcs11.ObjectHandle) *mlkemPairVerifier {
	v := &mlkemPairVerifier{session: session, priv: priv}
	if info := readAttributes(session, priv, pkcs11.CKA_PUBLIC_KEY_INFO)[0]; len(info) > 0 {
		if key, err := spkiPublicKey(info); err == nil && len(key) > 0 {
			v.info = key
			return v
		}
	}
	v.canProbe = isTrue(readAttributes(session, priv, pkcs11.CKA_DECAPSULATE)[0])
	return v
}

// check reports whether the public key object pub, whose CKA_VALUE is value, is the public half of
// the private key.
func (v *mlkemPairVerifier) check(pub pkcs11.ObjectHandle, value []byte) pairMatch {
	if v.info != nil {
		if bytes.Equal(v.info, value) {
			return pairVerified
		}
		return pairMismatch
	}
	if !v.canProbe {
		return pairUnverified
	}
	return v.probe(pub)
}

// probe encapsulates a fresh secret to pub and decapsulates the ciphertext with the private key.
// ML-KEM decapsulation under the wrong key does not fail but yields an unrelated secret (implicit
// rejection), so the two secrets agree only for the genuine public half. They are throwaway
// session objects, made readable so they can be compared, and destroyed straight away. Any
// failure leaves the candidate unverified.
func (v *mlkemPairVerifier) probe(pub pkcs11.ObjectHandle) pairMatch {
	template := func() []*pkcs11.Attribute {
		return []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
			pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, 32),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false),
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true),
		}
	}
	ctx, sh := v.session.ctx, v.session.handle
	mech := pkcs11.NewMechanism(pkcs11.CKM_ML_KEM, nil)

	ciphertext, encapsulated, err := ctx.EncapsulateKey(sh, mech, pub, template())
	if err != nil {
		return pairUnverified
	}
	defer func() { _ = ctx.DestroyObject(sh, encapsulated) }()
	decapsulated, err := ctx.DecapsulateKey(sh, mech, v.priv, template(), ciphertext)
	if err != nil {
		return pairUnverified
	}
	defer func() { _ = ctx.DestroyObject(sh, decapsulated) }()

	a := readAttributes(v.session, encapsulated, pkcs11.CKA_VALUE)[0]
	b := readAttributes(v.session, decapsulated, pkcs11.CKA_VALUE)[0]
	defer pkcs11.Wipe(a)
	defer pkcs11.Wipe(b)
	if len(a) == 0 || len(b) == 0 {
		return pairUnverified
	}
	if subtle.ConstantTimeCompare(a, b) == 1 {
		return pairVerified
	}
	return pairMismatch
}

// FindMLKEMKeyPair retrieves a previously created ML-KEM key pair, or an error if it cannot
// be found. At least one of id or label must be specified.
func (c *Context) FindMLKEMKeyPair(id, label []byte) (MLKEMKeyPair, error) {
	if c.closed.Get() {
		return nil, errClosed
	}
	result, err := c.FindMLKEMKeyPairs(id, label)
	if err != nil {
		return nil, err
	}
	return onlyMatch(result, fmt.Sprintf("ML-KEM key pair with id=%x and label=%x", id, label))
}

// FindMLKEMKeyPairs retrieves all matching ML-KEM key pairs, or a nil slice if none can be found.
// At least one of id or label must be specified.
func (c *Context) FindMLKEMKeyPairs(id, label []byte) ([]MLKEMKeyPair, error) {
	if c.closed.Get() {
		return nil, errClosed
	}
	if len(id) == 0 && len(label) == 0 {
		return nil, fmt.Errorf("id and label cannot both be empty")
	}
	attributes := NewAttributeSet()
	if len(id) > 0 {
		if err := attributes.Set(pkcs11.CKA_ID, id); err != nil {
			return nil, err
		}
	}
	if len(label) > 0 {
		if err := attributes.Set(pkcs11.CKA_LABEL, label); err != nil {
			return nil, err
		}
	}
	return c.FindMLKEMKeyPairsWithAttributes(attributes)
}

// FindMLKEMKeyPairsWithAttributes retrieves ML-KEM key pairs matching the given attributes.
// Attributes are matched against the private half; the public half is located by CKA_ID / CKA_LABEL.
// The attribute set must not contain CkaClass.
func (c *Context) FindMLKEMKeyPairsWithAttributes(attributes AttributeSet) ([]MLKEMKeyPair, error) {
	if c.closed.Get() {
		return nil, errClosed
	}
	if _, ok := attributes[pkcs11.CKA_CLASS]; ok {
		return nil, fmt.Errorf("keypair attribute set must not contain CkaClass")
	}

	var keys []MLKEMKeyPair
	err := c.withSession(func(session *pkcs11Session) error {
		privAttrs := attributes.Copy()
		if err := privAttrs.Set(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY); err != nil {
			return err
		}
		if err := privAttrs.Set(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_KEM); err != nil {
			return err
		}
		if err := c.requirePrivateObject(privAttrs); err != nil {
			return err
		}

		privHandles, err := findKeysWithAttributes(session, privAttrs.ToSlice())
		if err != nil {
			return err
		}

		for _, privHandle := range privHandles {
			k, err := c.makeMLKEMKeyPair(session, &privHandle)
			if errors.Is(err, errNoCkaID) || errors.Is(err, errNoPublicHalf) {
				continue
			}
			if err != nil {
				return err
			}
			keys = append(keys, k)
		}
		return nil
	})
	return keys, err
}
