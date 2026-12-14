// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package crypto11_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/eclipse-keypont/crypto11/v2"
)

// exampleContext is the Configure call every other example starts from: one
// Context per token, and the PIN fetched by a callback so it never lives in a Go
// string, which cannot be wiped.
//
// These examples have no output comments, so `go test` compiles them but does
// not run them: each needs a token, and a clean clone has none.
func exampleContext() *crypto11.Context {
	ctx, err := crypto11.Configure(&crypto11.Config{
		Path:       "/usr/lib/softhsm/libsofthsm2.so",
		TokenLabel: "token1",
		PinFunc:    func() ([]byte, error) { return []byte(os.Getenv("PKCS11_PIN")), nil },
	})
	if err != nil {
		log.Fatal(err)
	}
	return ctx
}

// crypto11 presents on-token keys through Go's crypto interfaces, so the half of
// an application that signs does not change when the key moves into an HSM. This
// generates an RSA key pair on the token and signs a SHA-256 digest with it;
// verification happens in software, with the public half exported from the token.
func ExampleContext_GenerateRSAKeyPairWithLabel() {
	ctx := exampleContext()
	defer func() { _ = ctx.Close() }()

	key, err := ctx.GenerateRSAKeyPairWithLabel([]byte("signing-key-id"), []byte("my-signing-key"), 3072)
	if err != nil {
		log.Fatal(err)
	}

	digest := sha256.Sum256([]byte("the message the token signs"))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		log.Fatal(err)
	}

	publicKey, ok := key.Public().(*rsa.PublicKey)
	if !ok {
		log.Fatal("the token returned an unexpected public key type")
	}
	if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature verified")
}

// SecretKey is not a cipher.Block — a block cipher would cost one round trip to
// the token per block — but it produces a cipher.AEAD, so AES-GCM runs on the
// token behind an interface every Go programmer already knows.
func ExampleSecretKey_NewGCM() {
	ctx := exampleContext()
	defer func() { _ = ctx.Close() }()

	key, err := ctx.GenerateSecretKeyWithLabel([]byte("aes-key-id"), []byte("my-aes-key"), 256, crypto11.CipherAES)
	if err != nil {
		log.Fatal(err)
	}

	aead, err := key.NewGCM()
	if err != nil {
		log.Fatal(err)
	}

	// A nonce must be NonceSize() bytes and must never be reused with the same
	// key. With Config.UseGCMIVFromHSM the token generates it instead.
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		log.Fatal(err)
	}

	sealed := aead.Seal(nil, nonce, []byte("hello, token"), nil)
	plaintext, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(plaintext))
}

// FindKeyPair looks an existing key up by CKA_ID and CKA_LABEL: a process
// restarts with the key still on the token, so the handle is looked up rather
// than kept. This is the path most applications take — generate once, provision
// the key out of band, then only ever find it.
func ExampleContext_FindKeyPair() {
	ctx := exampleContext()
	defer func() { _ = ctx.Close() }()

	signer, err := ctx.FindKeyPair([]byte("signing-key-id"), []byte("my-signing-key"))
	if err != nil {
		log.Fatal(err)
	}
	if signer == nil {
		log.Fatal("no key with that CKA_ID and CKA_LABEL on the token")
	}

	digest := sha256.Sum256([]byte("the message the token signs"))
	if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil {
		log.Fatal(err)
	}
}
