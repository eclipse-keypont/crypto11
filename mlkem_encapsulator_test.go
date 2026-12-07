// SPDX-FileCopyrightText: 2026 The Eclipse Foundation KeyPont project maintainers
// SPDX-License-Identifier: MIT

package crypto11

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMLKEMEncapsulatorCarriesParameterSet checks that the public-key view of an ML-KEM key pair
// knows the key's parameter set, and that the ciphertext-length check both Encapsulate entry points
// run is armed with it.
//
// MLKEMKeyPair.Encapsulate passes its own paramSet, but Encapsulator() used to return a
// pkcs11MLKEMEncapsulatorKey with no parameter set, and its Encapsulate passed a literal 0.
// checkMLKEMCiphertext reads an unknown parameter set — zero — as "leave the length to the token",
// so a module answering with a ciphertext of the wrong length was refused through one entry point
// and accepted through the other. The check is the only thing standing between the caller and a
// ciphertext that cannot be the one FIPS 203 fixes for the key.
func TestMLKEMEncapsulatorCarriesParameterSet(t *testing.T) {
	for _, paramSet := range []MLKEMParameterSet{MLKEM512, MLKEM768, MLKEM1024} {
		pair := &pkcs11MLKEMKeyPair{paramSet: paramSet}
		encapsulator, ok := pair.Encapsulator().(*pkcs11MLKEMEncapsulatorKey)
		require.True(t, ok, "Encapsulator() must return a *pkcs11MLKEMEncapsulatorKey")
		require.Equal(t, paramSet, encapsulator.paramSet,
			"the encapsulator must carry the key pair's parameter set")

		size, ok := mlkemCiphertextSize(paramSet)
		require.True(t, ok)
		// The same check encapsulateMLKEM runs on the ciphertext the token returns.
		require.ErrorIs(t, checkMLKEMCiphertext(encapsulator.paramSet, make([]byte, size-1)),
			errMLKEMCiphertextLength, "parameter set %d, short ciphertext", paramSet)
		require.ErrorIs(t, checkMLKEMCiphertext(encapsulator.paramSet, make([]byte, size+1)),
			errMLKEMCiphertextLength, "parameter set %d, long ciphertext", paramSet)
		require.NoError(t, checkMLKEMCiphertext(encapsulator.paramSet, make([]byte, size)),
			"parameter set %d, ciphertext of the length FIPS 203 fixes", paramSet)
	}
}
