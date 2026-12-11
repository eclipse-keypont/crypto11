// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

// Package crypto11 enables access to cryptographic keys from PKCS#11 using Go crypto API.
//
// # Configuration
//
// PKCS#11 tokens are accessed via Context objects. Each Context connects to one token.
//
// Context objects are created by calling Configure or ConfigureFromFile.
// In the latter case, the file should contain a JSON representation of
// a Config.
//
// # Key Generation and Usage
//
// There is support for generating DSA, RSA, ECDSA, Ed25519 and ML-DSA keys.
// These keys can be found later using FindKeyPair. All five key types implement
// the crypto.Signer interface and the RSA keys also implement crypto.Decrypter.
// Ed25519 keys need a token that implements PKCS#11 v3.0's CKM_EDDSA.
//
// ML-DSA keys (FIPS 204: ML-DSA-44, ML-DSA-65 and ML-DSA-87) need Go 1.27 or
// later, because they use crypto/mldsa, and a token that implements PKCS#11
// v3.2's CKM_ML_DSA. When crypto11 is built with an older Go version,
// GenerateMLDSAKeyPair, its variants and MLDSASigner do not exist. The finders
// that return many keys then skip ML-DSA keys on the token, and the finders
// that return one key report an error for them. The public key of an ML-DSA
// key is a *mldsa.PublicKey. Only pure ML-DSA is supported: HashML-DSA and an
// external mu (crypto.MLDSAMu) are refused. To select the hedged or the
// deterministic signing variant, type-assert the key to MLDSASigner.
//
// RSA keys obtained through FindKeyPair will need a type assertion to be
// used for decryption. Assert either crypto.Decrypter or SignerDecrypter, as you
// prefer.
//
// Symmetric keys can also be generated. These are found later using FindKey.
// See the documentation for SecretKey for further information.
//
// # Finding keys
//
// The finders look keys up by CKA_ID, CKA_LABEL or other attributes. When the
// Context logs in, a secret or private key matches only if it is a private
// object (CKA_PRIVATE = true), as every key crypto11 generates is. Only a
// logged-in user can create a private object, whereas many tokens let any
// session create public ones, so a public object carrying the right ID or label
// could otherwise stand in for the real key. To find a key that is a public
// object, pass CKA_PRIVATE = false to one of the WithAttributes finders.
//
// A finder that returns a single key (FindKey, FindKeyPair, FindPrivateKey,
// FindRSAKeyPair, FindMLKEMKeyPair and their variants) reports an error when
// more than one key matches, rather than picking one.
//
// # Sessions and concurrency
//
// Note that PKCS#11 session handles must not be used concurrently
// from multiple threads. Consumers of the Signer interface know
// nothing of this and expect to be able to sign from multiple threads
// without constraint. We address this as follows.
//
// 1. When a Context is created, a session is created and the user is
// logged in. This session remains open until the Context is closed,
// to ensure all object handles remain valid and to avoid repeatedly
// calling C_Login.
//
// 2. The Context also maintains a pool of read-write sessions. The pool expands
// dynamically as needed, but never beyond the maximum number of r/w sessions
// supported by the token (as reported by C_GetInfo). If other applications
// are using the token, a lower limit should be set in the Config.
//
// 3. Each operation transiently takes a session from the pool. They
// have exclusive use of the session, meeting PKCS#11's concurrency
// requirements. Sessions are returned to the pool afterwards and may
// be re-used.
//
// Behaviour of the pool can be tweaked via Config fields:
//
// - PoolWaitTimeout controls how long an operation can block waiting on a
// session from the pool. A zero value means there is no limit. Timeouts
// occur if the pool is fully used and additional operations are requested.
//
// - MaxSessions sets an upper bound on the number of sessions. If this value is zero,
// a default maximum is used (see DefaultMaxSessions). In every case the maximum
// supported sessions as reported by the token is obeyed.
//
// Context.PoolStats reports how the pool is coping, for metrics and for sizing
// the two values above.
//
// # Limitations
//
// The PKCS1v15DecryptOptions SessionKeyLen field is not implemented
// and an error is returned if it is nonzero.
// The reason for this is that it is not possible for crypto11 to guarantee the constant-time behavior in the specification.
// See https://github.com/eclipse-keypont/crypto11/issues/5 for further discussion.
//
// SecretKey is not a cipher.Block: each block would cost a round trip to the
// token. CBC runs on the token through cipher.BlockMode instead
// (NewCBCEncrypter, NewCBCDecrypter). Prefer the BlockModeCloser variants
// (NewCBCEncrypterCloser, NewCBCDecrypterCloser) and call Close, which
// cipher.BlockMode does not have: the plain variants hold a session until the
// garbage collector finalizes them or the Context is closed, whichever
// comes first.
// See https://github.com/eclipse-keypont/crypto11/issues/6 for further discussion.
package crypto11

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"

	"github.com/eclipse-keypont/crypto11/v2/internal/pool"
)

const (
	// DefaultMaxSessions controls the maximum number of concurrent sessions to
	// open, unless otherwise specified in the Config object.
	DefaultMaxSessions = 1024

	// DefaultGCMIVLength controls the expected length of IVs generated by the token
	DefaultGCMIVLength = 16

	// CryptoUser is the Thales vendor constant for CKU_CRYPTO_USER.
	CryptoUser = 0x80000001

	// DefaultUserType is the default PKCS#11 user type (CKU_USER).
	DefaultUserType = 1
)

// errTokenNotFound represents the failure to find the requested PKCS#11 token
var errTokenNotFound = errors.New("could not find PKCS#11 token")

// errClosed is returned if a Context is used after a call to Close.
var errClosed = errors.New("cannot used closed Context")

// pkcs11Object contains a reference to a loaded PKCS#11 object.
type pkcs11Object struct {
	// The PKCS#11 object handle.
	handle pkcs11.ObjectHandle

	// The PKCS#11 context. This is used  to find a session handle that can
	// access this object.
	context *Context
}

func (o *pkcs11Object) Delete() error {
	err := o.context.withSession(func(session *pkcs11Session) error {
		if err := session.ctx.DestroyObject(session.handle, o.handle); err != nil {
			return fmt.Errorf("failed to destroy key: %w", err)
		}
		return nil
	})
	if err == nil {
		o.handle = pkcs11.CK_INVALID_HANDLE
	}
	return err
}

// pkcs11PrivateKey contains a reference to a loaded PKCS#11 private key object.
type pkcs11PrivateKey struct {
	pkcs11Object

	// pubKeyHandle is a keyHandle to the public key.
	pubKeyHandle pkcs11.ObjectHandle

	// pubKey is an exported copy of the public key. We pre-export the key material because crypto.Signer.Public
	// doesn't allow us to return errors.
	pubKey crypto.PublicKey

	// checkKey is the public key a signature is verified with before it is returned, for a key
	// found without its public half (pubKey nil): read from the private key object itself. It is
	// nil when the token exposes none.
	checkKey crypto.PublicKey
}

// verificationKey returns the public key Sign checks signatures against: the key pair's public
// half, or the one read from the private key object, or nil.
func (k *pkcs11PrivateKey) verificationKey() crypto.PublicKey {
	if k.pubKey != nil {
		return k.pubKey
	}
	return k.checkKey
}

// Delete implements Signer.Delete.
func (k *pkcs11PrivateKey) Delete() error {
	err := k.pkcs11Object.Delete()
	if err != nil {
		return err
	}

	if k.pubKeyHandle == pkcs11.CK_INVALID_HANDLE {
		// The key pair was found with no public key object on the token, its
		// public half taken from a certificate, so there is nothing more to
		// destroy. The certificate is a separate object and is left in place;
		// DeleteCertificate removes it.
		return nil
	}

	err = k.context.withSession(func(session *pkcs11Session) error {
		if err := session.ctx.DestroyObject(session.handle, k.pubKeyHandle); err != nil {
			return fmt.Errorf("failed to destroy public key: %w", err)
		}
		return nil
	})
	if err == nil {
		k.pubKeyHandle = pkcs11.CK_INVALID_HANDLE
	}
	return err
}

// A Context stores the connection state to a PKCS#11 token. Use Configure or ConfigureFromFile to create a new
// Context. Call Close when finished with the token, to free up resources.
//
// All functions, except Close, are safe to call from multiple goroutines.
type Context struct {
	// Atomic fields must be at top (according to the package owners)
	closed pool.AtomicBool

	// closeOnce makes Close idempotent.
	closeOnce sync.Once

	// activeOps counts the operations holding a session, from beginOp in
	// getSession to endOp in putSession, so that Close can wait for them.
	// closing, under opsMu, is set by Close before it waits: from then on
	// beginOp fails at once. A sync.RWMutex did this job before, but a waiting
	// writer blocks new readers, so an operation started by a goroutine that
	// already held a session (a CBC block mode and then an HMAC) deadlocked
	// against a pending Close.
	//
	// The count is a plain int rather than a sync.WaitGroup because Close has to
	// re-read it: it ends the operations a stateful object still holds (see
	// heldHMACs) and only then waits, and an operation counted after Close's last
	// sweep would otherwise be waited on with nothing left to end it.
	// opsCond, which uses opsMu as its locker, wakes Close whenever the count falls.
	opsMu     sync.Mutex
	closing   bool
	activeOps int
	opsCond   *sync.Cond

	// heldHMACs and heldBlockModes are the stateful objects that hold a pooled
	// session between calls: an HMAC from its first Write until Sum, a CBC block
	// mode for its whole life. Each is registered when it takes its session and
	// removed when it gives it back, so Close can end them deterministically
	// instead of waiting for the finalizer that releases a dropped object. The
	// references are weak — see opHolderRegistry.
	heldHMACs      opHolderRegistry[hmacImplementation]
	heldBlockModes opHolderRegistry[blockModeCloser]

	// closeCtx is cancelled by Close, to wake operations waiting for a pooled
	// session. One that holds a session already would otherwise wait for
	// another for ever, and Close with it.
	closeCtx    context.Context
	cancelClose context.CancelFunc

	ctx moduleCtx
	cfg *Config

	token *pkcs11.TokenInfo
	slot  pkcs11.SlotID
	pool  *pool.ResourcePool

	// persistentSession is a session held open so we can be confident handles and login status
	// persist for the duration of this context. Session objects are created on it too (see
	// withObjectSession), one caller at a time under persistentMu.
	persistentSession pkcs11.SessionHandle
	persistentMu      sync.Mutex
}

// Signer is a PKCS#11 key that implements crypto.Signer.
//
// A Signer can only sign. To also decrypt with an existing key pair, use SignerDecrypter and the
// FindRSAKeyPair, FindRSAKeyPairs, FindRSAKeyPairsWithAttributes and FindAllRSAKeyPairs finders:
// RSA is the only supported key type that can both sign and decrypt.
type Signer interface {
	crypto.Signer

	// Delete deletes the key pair from the token. A key pair whose public half
	// came from a certificate, because the token holds no public key object
	// for it, loses only its private key; the certificate is left for
	// DeleteCertificate.
	//
	// Delete must not run concurrently with another operation on the same
	// key. Once it has returned, any further use of the key fails with an
	// invalid-handle error; an operation already in flight when the objects
	// are destroyed may fail, or — if the token has recycled the handle for
	// a new object by then — complete against that object instead.
	Delete() error
}

// SignerDecrypter is a PKCS#11 key implements crypto.Signer and crypto.Decrypter.
//
// Use the FindRSAKeyPair, FindRSAKeyPairs, FindRSAKeyPairsWithAttributes and FindAllRSAKeyPairs
// finders to obtain one; the generic FindKeyPair family returns a Signer, which cannot decrypt.
type SignerDecrypter interface {
	Signer

	// Decrypt implements crypto.Decrypter.
	Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) (plaintext []byte, err error)
}

// PrivateKey is a dedicated interface for signing operations using a private key only, without the
// need of specifying a public Key.
// Despite being very similar to Signer, PrivateKey does not include the  method to return the
// public key from the private key.
// One usecase implemented by PrivateKey is a pkcs11 store protecting a private key without its
// public pair.
type PrivateKey interface {
	Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error)

	KeyType() uint
}

// RSAPrivateKey is a dedicated interface for signing operations or decryption operations using an
// RSA private key only, without the need of specifying a public Key.
// Despite being very similar to SignerDecrypter, RSAPrivateKey does not include the  method to
// return the public key from the private key.
// One usecase implemented by RSAPrivateKey is a pkcs11 store protecting a private key without its
// public pair.
type RSAPrivateKey interface {
	Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error)

	Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) (plaintext []byte, err error)

	KeyType() uint
}

// Encapsulator represents a KEM public key that can encapsulate a shared secret.
type Encapsulator interface {
	// Bytes returns the raw public-key encoding.
	Bytes() (raw []byte, err error)

	// Encapsulate generates a ciphertext and derives the shared secret as a key on the token,
	// using sharedSecretAttrs as the key template. Send the ciphertext to the holder of the
	// matching private key so they can derive the same shared secret.
	// CKA_KEY_TYPE must identify a key type supported by [Ciphers].
	// Unless explicitly set in the template, the key is sensitive, not extractable and
	// private where the token supports login.
	Encapsulate(sharedSecretAttrs AttributeSet) (ciphertext []byte, sharedSecret *SecretKey, err error)
}

// errAmbiguousToken is returned when more than one token matches the configured label or serial
// number. Labels are chosen by whoever initialises a token, and nothing makes them unique.
var errAmbiguousToken = errors.New("more than one PKCS#11 token matches")

// findToken finds a token given exactly one of serial, label or slotNumber
func (c *Context) findToken(slots []pkcs11.SlotID, serial, label string, slotNumber *int) (pkcs11.SlotID, *pkcs11.TokenInfo, error) {
	infos := make([]pkcs11.TokenInfo, len(slots))
	for i, slot := range slots {
		tokenInfo, err := c.ctx.GetTokenInfo(slot)
		if err != nil {
			return 0, nil, err
		}
		infos[i] = tokenInfo
	}
	i, err := selectToken(slots, infos, serial, label, slotNumber)
	if err != nil {
		return 0, nil, err
	}
	return slots[i], &infos[i], nil
}

// selectToken returns the index of the one token, among slots and their token infos, that
// matches the selector, exactly one of serial, label or slotNumber. More than one match is an
// error rather than a choice: a token whose label or serial copies the intended one's, initialised
// in another slot, would otherwise be picked whenever its slot is listed first.
func selectToken(slots []pkcs11.SlotID, infos []pkcs11.TokenInfo, serial, label string, slotNumber *int) (int, error) {
	match := -1
	var matchSlot pkcs11.SlotID
	for i, slot := range slots {
		if (slotNumber != nil && pkcs11.SlotID(*slotNumber) == slot) ||
			(infos[i].SerialNumber != "" && infos[i].SerialNumber == serial) ||
			(infos[i].Label != "" && infos[i].Label == label) {
			if match >= 0 {
				return 0, fmt.Errorf("%w: slots %d and %d", errAmbiguousToken, matchSlot, slot)
			}
			match, matchSlot = i, slot
		}
	}
	if match < 0 {
		return 0, errTokenNotFound
	}
	return match, nil
}

// Config holds PKCS#11 configuration information.
//
// A token may be selected by label, serial number or slot number. It is an error to specify
// more than one way to select the token.
//
// Supply this to Configure(), or alternatively use ConfigureFromFile().
type Config struct {
	// Full path to PKCS#11 library. It must be absolute: a relative path would be resolved
	// against the working directory, and loading a library runs its code.
	Path string

	// pcks11.ctx
	PKCS11Ctx *pkcs11.Ctx

	// Token serial number.
	TokenSerial string

	// Token label.
	TokenLabel string

	// SlotNumber identifies a token to use by the slot containing it.
	SlotNumber *int

	// User PIN (password).
	//
	// A Go string cannot be wiped, so a PIN given here stays in process memory
	// until the garbage collector happens to reclaim it, however briefly
	// Configure needed it. Prefer PinFunc when the PIN can be fetched on
	// demand.
	Pin string

	// PinFunc, when set, supplies the PIN instead of Pin. It is called once,
	// from Configure, and the slice it returns is wiped as soon as C_Login has
	// run — so a caller can read the PIN from a secret store, a file or the
	// environment at that moment and keep no copy of its own. Configure does
	// not retain the function. It is ignored when LoginNotSupported is set.
	PinFunc func() ([]byte, error) `json:"-"`

	// Maximum number of concurrent sessions to open. If zero, DefaultMaxSessions is used.
	// Otherwise, the value specified must be at least 2.
	MaxSessions int

	// User type identifies the user type logging in. If zero, DefaultUserType is used.
	UserType int

	// Maximum time to wait for a session from the sessions pool. Zero means wait indefinitely.
	//
	// A caller that holds a session while it waits for another, such as a CBC block mode that
	// is still open while an HMAC is written to, can wait for ever once every session is held
	// that way: with zero, nothing ends that wait but Close. Set a timeout when requests use
	// more than one key operation at a time.
	PoolWaitTimeout time.Duration

	// LoginNotSupported should be set to true for tokens that do not support logging in.
	LoginNotSupported bool

	// ReadOnlySessions, when true, opens every session without CKF_RW_SESSION,
	// so crypto11 only ever holds read-only sessions on the token.
	//
	// This is for tokens that refuse a read/write session outright — some
	// devices answer C_OpenSession with CKR_TOKEN_WRITE_PROTECTED — and for
	// deployments that only ever sign, verify, encrypt or decrypt with keys
	// provisioned elsewhere and would rather not hold write access at all.
	//
	// A read-only session cannot create or destroy objects, so key generation,
	// key import and object deletion fail with CKR_SESSION_READ_ONLY while this
	// is set. Operations on keys that already exist on the token are unaffected.
	ReadOnlySessions bool

	// UseGCMIVFromHSM should be set to true for tokens such as CloudHSM, which ignore the supplied IV for
	// GCM mode and generate their own. How Seal returns that IV depends on GCMIVFromHSMControl:
	//
	//   - with SupplyIvForHSMGCMEncrypt, the token writes the IV into the IV buffer of CK_GCM_PARAMS, and Seal
	//     copies it into the nonce slice, which must be GCMIVLength bytes long (12 for CloudHSM);
	//   - without it, no IV buffer is passed, and the token appends the IV to the ciphertext and tag. The nonce
	//     passed to Seal is not used and may be empty.
	//
	// Seal panics if the token turns out not to have generated an IV, since every message would then be
	// encrypted under the same one.
	UseGCMIVFromHSM bool

	// GCMIVLength is the length of IVs to use in GCM mode, and the NonceSize of the AEAD NewGCM returns. It
	// must be at least 12 bytes. Refer to NIST SP800-38D for guidance on the length of RBG-based IVs in GCM
	// mode. When UseGCMIVFromHSM is true, it is the length of the IV the token generates.
	GCMIVLength int

	GCMIVFromHSMControl GCMIVFromHSMConfig
}

// GCMIVFromHSMConfig controls IV buffer management for tokens that generate their own GCM IVs.
type GCMIVFromHSMConfig struct {

	// SupplyIvForHSMGCMEncrypt passes an IV buffer of GCMIVLength bytes to C_EncryptInit, for tokens that
	// write the IV they generate into it. Without it the token is expected to append the IV to the ciphertext.
	SupplyIvForHSMGCMEncrypt bool

	// SupplyIvForHSMGCMDecrypt passes the nonce to C_DecryptInit as the IV. Without it no IV is passed, for
	// tokens that read it from the ciphertext.
	SupplyIvForHSMGCMDecrypt bool
}

// moduleReferences holds the different contexts using a particular P11 library. It must not be read or modified
// without holding moduleReferencesMutex.
var moduleReferences = map[string]moduleRef{}
var moduleReferencesMutex = sync.Mutex{}

// Specific moduleRef with its context and reference count.
type moduleRef struct {
	ctx      moduleCtx
	refCount int
}

// Creates new context or returns an existing one if one has been already created.
func openModule(path string) (moduleCtx, error) {
	moduleReferencesMutex.Lock()
	defer moduleReferencesMutex.Unlock()

	// A relative path is refused, as pkcs11-go refuses it: resolved against the
	// working directory, it would load whatever library sits there under that
	// name, and loading a module runs its code. Making it absolute here, as this
	// function used to, defeated that check.
	if !filepath.IsAbs(path) {
		return moduleCtx{}, fmt.Errorf("module path must be absolute, got %q", path)
	}
	// Clean BEFORE consulting the cache. The cache key and the actual library
	// load must agree; otherwise two spellings of the same library
	// ("/opt/./lib.so" vs "/opt/lib.so") would each open and C_Initialize the
	// module separately, and the second C_Initialize fails with
	// CKR_CRYPTOKI_ALREADY_INITIALIZED.
	absPath := filepath.Clean(path)

	if mod, ok := moduleReferences[absPath]; ok {
		// Module with given path has been already initialized.
		moduleReferences[absPath] = moduleRef{
			ctx:      mod.ctx,
			refCount: mod.refCount + 1,
		}

		return mod.ctx, nil
	}

	ctx, err := pkcs11.New(absPath)
	if err != nil {
		return moduleCtx{}, fmt.Errorf("failed to open module: %w", err)
	}

	if err := ctx.Initialize(); err != nil {
		ctx.Destroy()
		return moduleCtx{}, fmt.Errorf("failed to initialize module: %w", err)
	}

	modCtx := moduleCtx{Ctx: ctx, path: absPath}
	moduleReferences[absPath] = moduleRef{
		ctx:      modCtx,
		refCount: 1,
	}
	return modCtx, nil
}

// Context to a specific module. Users of the module all share the same context.
type moduleCtx struct {
	*pkcs11.Ctx

	// path is the key under which this module is held in moduleReferences.
	path string
}

// errModuleRefCount is returned by Close when the reference count for the
// module no longer matches the Contexts holding it — a Context closed through
// something other than Context.Close, or a moduleCtx copied and closed twice.
var errModuleRefCount = errors.New("PKCS#11 module reference count is inconsistent")

// Close drops reference to its associated module and does cleanup if it is the last reference.
//
// The refcount is the only thing standing between the shared *pkcs11.Ctx and a
// use-after-free, so drift is reported rather than acted on: an error, not a
// panic, and never a Destroy the count does not justify.
func (mc moduleCtx) Close() error {
	moduleReferencesMutex.Lock()
	defer moduleReferencesMutex.Unlock()

	mod, ok := moduleReferences[mc.path]
	if !ok || mod.ctx.Ctx != mc.Ctx || mod.refCount < 1 {
		return errModuleRefCount
	}

	if mod.refCount == 1 {
		// Do cleanup as last reference.
		_ = mc.Finalize()
		mc.Destroy()
		delete(moduleReferences, mc.path)
		forgetLogins(mc.path)
		return nil
	}
	// Decrement reference count.
	moduleReferences[mc.path] = moduleRef{
		ctx:      mod.ctx,
		refCount: mod.refCount - 1,
	}
	return nil
}

// Configure creates a new Context based on the supplied PKCS#11 configuration.
func Configure(config *Config) (*Context, error) {
	// Check for exactly one way to select a token
	var fields []string
	if config.SlotNumber != nil {
		fields = append(fields, "slot number")
	}
	if config.TokenLabel != "" {
		fields = append(fields, "token label")
	}
	if config.TokenSerial != "" {
		fields = append(fields, "token serial number")
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("config must specify exactly one way to select a token: none given")
	} else if len(fields) > 1 {
		return nil, fmt.Errorf("config must specify exactly one way to select a token: %v given", strings.Join(fields, ", "))
	}

	// Work on a private copy so that callers can reuse their Config after
	// Configure returns and are never surprised by our default-filling or PIN
	// clearing.
	cfgCopy := *config
	config = &cfgCopy

	if config.MaxSessions == 0 {
		config.MaxSessions = DefaultMaxSessions
	}
	if config.MaxSessions == 1 {
		return nil, errors.New("MaxSessions must be larger than 1")
	}

	if config.UserType == 0 {
		config.UserType = DefaultUserType
	}
	userType, err := loginUserType(config.UserType)
	if err != nil {
		return nil, err
	}

	if config.GCMIVLength == 0 {
		config.GCMIVLength = DefaultGCMIVLength
	}

	var modCtx moduleCtx
	if config.PKCS11Ctx != nil {
		modCtx.Ctx = config.PKCS11Ctx
	} else {
		var err error
		modCtx, err = openModule(config.Path)
		if err != nil {
			return nil, fmt.Errorf("failed to create module context: %w", err)
		}
	}

	instance := &Context{
		cfg: config,
		ctx: modCtx,
	}
	// The registries end their objects' operations through a method, not a closure, so that they do
	// not capture the object and keep its finalizer from ever running.
	instance.heldHMACs.end = (*hmacImplementation).closeHeldOp
	instance.heldBlockModes.end = (*blockModeCloser).closeHeldOp
	instance.closeCtx, instance.cancelClose = context.WithCancel(context.Background())

	// Everything acquired from here on is released again if Configure fails
	// part-way. Dropping the module reference alone is not enough: when another
	// Context shares the module, moduleCtx.Close only decrements a refcount and
	// never finalizes the library, so a persistent session opened just before a
	// failed C_Login would otherwise stay open — inaccessible to anyone — and
	// each retry against a token that keeps rejecting the PIN would consume one
	// more of the token's sessions until it ran out.
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		if instance.persistentSession != 0 {
			_ = instance.ctx.CloseSession(instance.persistentSession)
		}
		if instance.pool != nil {
			instance.pool.Close()
		}
		_ = instance.ctx.Close()
	}()

	slots, err := instance.ctx.GetSlotList(true)
	if err != nil {
		return nil, fmt.Errorf("failed to list PKCS#11 slots: %w", err)
	}

	instance.slot, instance.token, err = instance.findToken(slots, config.TokenSerial, config.TokenLabel, config.SlotNumber)
	if err != nil {
		return nil, err
	}

	// Create the session pool.
	maxSessions, err := effectiveMaxSessions(instance.cfg.MaxSessions, instance.token.MaxRwSessionCount)
	if err != nil {
		return nil, err
	}

	// We will use one session to keep state alive, so the pool gets maxSessions - 1
	instance.pool = pool.NewResourcePool(instance.resourcePoolFactoryFunc, maxSessions-1, maxSessions-1, 0, 0)

	// Create a long-term session and log it in (if supported). This session won't be used by callers, instead it is
	// used to keep a connection alive to the token to ensure object handles and the log in status remain accessible.
	instance.persistentSession, err = instance.ctx.OpenSession(instance.slot, instance.sessionFlags())
	if err != nil {
		return nil, fmt.Errorf("failed to create long term session: %w", err)
	}

	if !config.LoginNotSupported {
		// Try to log in our persistent session. This may fail with CKR_USER_ALREADY_LOGGED_IN if another instance
		// already exists.
		//
		// Hold the PIN in a []byte only for the duration of the login call and
		// wipe it immediately afterwards, so the secret does not linger in a
		// heap buffer for the lifetime of the process.
		var pin []byte
		if config.PinFunc != nil {
			if pin, err = config.PinFunc(); err != nil {
				return nil, fmt.Errorf("PinFunc: %w", err)
			}
		} else {
			pin = []byte(instance.cfg.Pin)
		}
		// login wipes the PIN, and accepts CKR_USER_ALREADY_LOGGED_IN only for the PIN this
		// process logged the token in with.
		if err = instance.login(userType, pin); err != nil {
			return nil, fmt.Errorf("failed to log into long term session: %w", err)
		}
	}

	// Drop our references to the PIN now that login is complete; neither is
	// needed again and there is no reason to keep the secret reachable.
	instance.cfg.Pin = ""
	instance.cfg.PinFunc = nil

	succeeded = true
	return instance, nil
}

// effectiveMaxSessions clamps the configured session limit to the number of
// read/write sessions the token says it can hold, and checks that at least two
// remain: one persistent session carrying the login state, and at least one
// for the pool. The pool constructor panics on a zero capacity, so a token
// advertising a single read/write session — a legitimately small one, or one
// returning a corrupted CK_TOKEN_INFO — has to be turned away here with an
// error rather than allowed to take the process down.
func effectiveMaxSessions(configured int, tokenMax uint) (int, error) {
	limit := configured
	if tokenMax != pkcs11.CK_EFFECTIVELY_INFINITE && tokenMax != pkcs11.CK_UNAVAILABLE_INFORMATION {
		limit = min(limit, castDown(tokenMax))
	}
	if limit < 2 {
		return 0, fmt.Errorf("token allows %d read/write session(s); crypto11 needs at least 2 (one persistent, one pooled)", limit)
	}
	return limit, nil
}

// loginUserType maps Config.UserType to the CK_USER_TYPE handed to C_Login.
//
// Only CKU_USER and the Thales CryptoUser vendor type are meaningful for a
// crypto11 login. Anything else used to be silently treated as CryptoUser,
// so a typo — or CKU_SO, which is 0 and therefore indistinguishable from
// "unset" — logged in as a different principal than the one configured.
//
// CryptoUser is compared through uint32 because its value, 0x80000001, does
// not fit a 32-bit int and the Config field is an int.
func loginUserType(userType int) (uint, error) {
	switch {
	case userType == DefaultUserType:
		return pkcs11.CKU_USER, nil
	// CryptoUser (0x80000001) is a 32-bit CK_USER_TYPE value; the narrowing
	// conversion is the documented normalization for this comparison.
	case uint32(userType) == CryptoUser: // #nosec G115 -- deliberate CK_USER_TYPE normalization
		return CryptoUser, nil
	default:
		return 0, fmt.Errorf("unsupported UserType %d: use DefaultUserType (CKU_USER) or CryptoUser", userType)
	}
}

// castDown returns orig as a signed integer. If an overflow would have occurred,
// the maximum possible value is returned.
func castDown(orig uint) int {
	// From https://stackoverflow.com/a/6878625/474189
	const maxUint = ^uint(0)
	const maxInt = int(maxUint >> 1)

	if orig > uint(maxInt) {
		return maxInt
	}

	return int(orig)
}

// ConfigureFromFile is a convenience method, which parses the configuration file
// and calls Configure. The configuration file should be a JSON representation
// of a Config object.
//
// The file must be owned by the current user or root, and writable by its owner
// alone, since it names the library Configure loads. A file whose Pin is set is
// also refused unless it is readable by its owner alone (no group or other
// permission bits). None of this is checked on Windows. Keeping the PIN
// out of the file altogether — Configure with a PinFunc, or a Pin taken from a
// secret store — is the better arrangement.
func ConfigureFromFile(configLocation string) (*Context, error) {
	config, err := loadConfigFromFile(configLocation)
	if err != nil {
		return nil, err
	}

	return Configure(config)
}

// loadConfigFromFile reads a Config struct from a file.
func loadConfigFromFile(configLocation string) (*Config, error) {
	file, err := os.Open(configLocation) // #nosec G304 -- configLocation is a caller-supplied library parameter, not untrusted network input
	if err != nil {
		return nil, fmt.Errorf("could not open config file: %s: %w", configLocation, err)
	}
	defer func() {
		closeErr := file.Close()
		if err == nil {
			err = closeErr
		}
	}()

	configDecoder := json.NewDecoder(file)
	config := &Config{}
	if err = configDecoder.Decode(config); err != nil {
		return nil, fmt.Errorf("could not decode config file: %w", err)
	}

	// The file names the library Configure loads into this process, so anyone
	// who can write to it can run code here, PIN or not. A file that carries
	// the PIN is also a credential and has to be protected like one. The checks
	// are on the open file, not the path, so they cannot be raced. Windows file
	// modes do not express this and are not checked.
	if runtime.GOOS != "windows" {
		info, err := file.Stat()
		if err != nil {
			return nil, fmt.Errorf("could not stat config file: %w", err)
		}
		if err := checkConfigFileOwner(info); err != nil {
			return nil, fmt.Errorf("config file %s is %w; whoever owns it can rewrite it", configLocation, err)
		}
		mode := info.Mode().Perm()
		if mode&0o022 != 0 {
			return nil, fmt.Errorf("config file %s is writable by other users (mode %04o); restrict writing to its owner (chmod go-w)", configLocation, mode)
		}
		if config.Pin != "" && mode&0o077 != 0 {
			return nil, fmt.Errorf("config file %s holds a PIN but is readable by other users (mode %04o); restrict it to its owner (chmod 600) or move the PIN out of the file", configLocation, mode)
		}
	}
	return config, nil
}

// Close releases resources used by the Context and unloads the PKCS #11 library if there are no other
// Contexts using it. Close blocks until existing operations have finished. An HMAC or a CBC block
// mode that is still open — including one the caller has dropped and would otherwise release only
// from its finalizer — is ended first, so it gives its session back rather than holding Close up
// until a garbage collection. A closed Context cannot be reused.
// Close is idempotent: calling it more than once is safe and returns nil on subsequent calls.
func (c *Context) Close() error {
	// sync.Once guarantees the teardown runs exactly once even if Close is
	// called concurrently or repeatedly. Running it twice would double-close the
	// pool and trip moduleCtx.Close's refcount panic.
	var err error
	c.closeOnce.Do(func() {
		// Keep new operations out, wake those waiting for a pooled session, and
		// wait for every operation that holds a session.
		c.opsMu.Lock()
		c.closing = true
		if c.opsCond == nil {
			c.opsCond = sync.NewCond(&c.opsMu)
		}
		c.opsMu.Unlock()
		if c.cancelClose != nil {
			c.cancelClose()
		}
		c.waitForOps()

		c.closed.Set(true)

		// Nothing is checked out any more, so this returns at once.
		c.pool.Close()

		// Close our long-term session. We ignore any returned error,
		// since we plan to kill our collection to the library anyway.
		_ = c.ctx.CloseSession(c.persistentSession)
		c.persistentSession = 0

		// Drop reference to the held context. May destroy the module instance
		// if this is the last reference to it.
		err = c.ctx.Close()
	})

	return err
}
