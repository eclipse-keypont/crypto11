// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/require"
)

// TestCloseEndsAbandonedOperations checks that Close returns when an HMAC or a CBC block mode has
// been dropped mid-operation, without waiting for a garbage collection.
//
// Both objects take a pooled session when their operation starts — an HMAC at its first Write, a
// block mode at construction — and give it back only from Sum, Reset, Close, or the finalizer that
// releases them if the caller does none of those. Close waits for every session to be given back,
// so before they were registered on the Context an abandoned object held Close up until the
// collector happened to run its finalizer, and nothing allocates while Close is parked, so nothing
// made it run.
func TestCloseEndsAbandonedOperations(t *testing.T) {
	// The finalizer is exactly what this test must not rely on: with the collector off, a session
	// is given back only by something else, and the fix failing shows up as the timeout below
	// rather than as a lucky collection. The collector is restored for the rest of the package.
	previous := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(previous) })

	const timeout = 5 * time.Second

	for _, test := range []struct {
		name string
		// cipher and bits describe the key the abandoned operation runs on; mech is skipped when
		// the token does not offer it.
		cipher *SymmetricCipher
		bits   int
		mech   uint
		// abandon starts an operation that holds a pooled session, and drops the object holding it.
		abandon func(t *testing.T, key *SecretKey)
	}{
		{"hmac", CipherHMACSHA256, 256, pkcs11.CKM_SHA256_HMAC, abandonHMAC},
		{"cbc block mode", CipherAES, 256, pkcs11.CKM_AES_CBC, abandonBlockMode},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, err := Configure(testConfig(t))
			require.NoError(t, err)
			// Deliberately not testContext: its cleanup would call Close again, and a Close that
			// wedges must not wedge the test binary at the end of the run.
			t.Cleanup(func() { closeWithin(t, ctx, timeout) })

			skipIfMechUnsupported(t, ctx, test.mech)
			id := randomBytes()
			key, err := ctx.GenerateSecretKey(id, test.bits, test.cipher)
			require.NoError(t, err)
			// The Context is closed by the time this runs, so the key goes through a fresh one.
			t.Cleanup(func() { deleteSecretKey(t, id) })

			test.abandon(t, key)

			closeWithin(t, ctx, timeout)
			require.Zero(t, ctx.PoolStats().Capacity, "Close returned without closing the pool")
		})
	}
}

// TestCloseWithOperationInFlight checks that Close can end a stateful object another goroutine is
// still using. The object and Close serialise on the object's own lock: Close waits for a Write in
// flight to finish rather than taking the session out from under it, and the Write that follows
// Close's teardown fails instead of running on a session already given back. Run under -race, this
// is also what proves the lock is there.
func TestCloseWithOperationInFlight(t *testing.T) {
	ctx, err := Configure(testConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { closeWithin(t, ctx, 5*time.Second) })

	skipIfMechUnsupported(t, ctx, pkcs11.CKM_SHA256_HMAC)
	id := randomBytes()
	key, err := ctx.GenerateSecretKey(id, 256, CipherHMACSHA256)
	require.NoError(t, err)
	t.Cleanup(func() { deleteSecretKey(t, id) })

	hi, err := key.NewHMAC(pkcs11.CKM_SHA256_HMAC, 0)
	require.NoError(t, err)

	started := make(chan error, 1)
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		first := true
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Once Close has ended the operation this fails; the point is that it must not
			// race with the teardown, and must not keep it waiting.
			_, err := hi.Write([]byte("in flight"))
			if first {
				started <- err
				first = false
			}
			runtime.Gosched()
		}
	}()

	// The first Write is what takes the session, so Close must not run before it has: the
	// operation has to be open for this test to be about ending one.
	select {
	case err := <-started:
		require.NoError(t, err, "the first Write must start the operation")
	case <-time.After(5 * time.Second):
		t.Fatal("the writer never wrote")
	}

	closeWithin(t, ctx, 5*time.Second)
	close(stop)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("the writer did not stop after Close")
	}
}

// closeWithin calls ctx.Close in a goroutine and fails the test if it has not returned within d,
// naming the abandoned operation Close was waiting for. Running it in a goroutine is what turns the
// defect — Close parked on a session only a finalizer will release — into a test failure instead of
// a hung suite.
func closeWithin(t *testing.T, ctx *Context, d time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- ctx.Close() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(d):
		t.Errorf("Close did not return within %s: it is waiting for a session an abandoned operation holds", d)
	}
}

// abandonHMAC starts an HMAC's signing operation, which takes a pooled session, and drops the hash
// without Sum or Reset. //go:noinline keeps the object's lifetime inside this call, so it is
// unreachable once it returns.
//
//go:noinline
func abandonHMAC(t *testing.T, key *SecretKey) {
	t.Helper()
	hi, err := key.NewHMAC(pkcs11.CKM_SHA256_HMAC, 0)
	require.NoError(t, err)
	_, err = hi.Write([]byte("abandoned mid-operation"))
	require.NoError(t, err)
}

// abandonBlockMode starts a CBC encryption, which takes a pooled session at construction, processes
// a block, and drops the block mode without Close. //go:noinline is for the same reason as in
// abandonHMAC.
//
//go:noinline
func abandonBlockMode(t *testing.T, key *SecretKey) {
	t.Helper()
	blockMode, err := key.NewCBCEncrypter(make([]byte, key.Cipher.BlockSize))
	require.NoError(t, err)
	block := make([]byte, blockMode.BlockSize())
	blockMode.CryptBlocks(block, block)
}

// deleteSecretKey removes the key with id through a Context of its own, for a test whose Context is
// already closed. A key that is already gone is not an error.
func deleteSecretKey(t *testing.T, id []byte) {
	t.Helper()
	other, err := Configure(testConfig(t))
	require.NoError(t, err)
	defer func() { _ = other.Close() }()
	if key, err := other.FindKey(id, nil); err == nil {
		_ = key.Delete()
	}
}
