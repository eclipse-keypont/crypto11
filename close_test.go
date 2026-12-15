// SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
// SPDX-License-Identifier: MIT

package crypto11

import (
	"crypto/dsa"
	"crypto/elliptic"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/assert"

	"github.com/stretchr/testify/require"
)

func TestErrorAfterClosed(t *testing.T) {
	ctx := testContext(t)

	err := ctx.Close()
	require.NoError(t, err)

	bytes := randomBytes()

	_, err = ctx.FindKey(bytes, nil)
	assert.Equal(t, errClosed, err)

	_, err = ctx.FindKeys(bytes, nil)
	assert.Equal(t, errClosed, err)

	_, err = ctx.FindKeysWithAttributes(NewAttributeSet())
	assert.Equal(t, errClosed, err)

	_, err = ctx.FindKeyPair(bytes, nil)
	assert.Equal(t, errClosed, err)

	_, err = ctx.FindKeyPairs(bytes, nil)
	assert.Equal(t, errClosed, err)

	_, err = ctx.FindKeyPairsWithAttributes(NewAttributeSet())
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateSecretKey(bytes, 256, CipherAES)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateSecretKeyWithLabel(bytes, bytes, 256, CipherAES)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateRSAKeyPair(bytes, 2048)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateRSAKeyPairWithLabel(bytes, bytes, 2048)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateDSAKeyPair(bytes, dsaSizes[dsa.L1024N160])
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateDSAKeyPairWithLabel(bytes, bytes, dsaSizes[dsa.L1024N160])
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateECDSAKeyPair(bytes, elliptic.P224())
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateECDSAKeyPairWithLabel(bytes, bytes, elliptic.P224())
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateEd25519KeyPair(bytes)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateEd25519KeyPairWithLabel(bytes, bytes)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GenerateEd25519KeyPairWithAttributes(NewAttributeSet(), NewAttributeSet())
	assert.Equal(t, errClosed, err)

	_, err = ctx.NewRandomReader()
	assert.Equal(t, errClosed, err)

	cert := generateRandomCert(t)

	err = ctx.ImportCertificate(bytes, cert)
	assert.Equal(t, errClosed, err)

	err = ctx.ImportCertificateWithLabel(bytes, bytes, cert)
	assert.Equal(t, errClosed, err)

	err = ctx.ImportCertificateWithAttributes(NewAttributeSet(), cert)

	assert.Equal(t, errClosed, err)

	_, err = ctx.FindCertificateChain(bytes, nil, nil)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GetAttribute(nil, pkcs11.CKA_LABEL)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GetAttributes(nil, []AttributeType{pkcs11.CKA_LABEL})
	assert.Equal(t, errClosed, err)

	_, err = ctx.GetPubAttribute(nil, pkcs11.CKA_LABEL)
	assert.Equal(t, errClosed, err)

	_, err = ctx.GetPubAttributes(nil, []AttributeType{pkcs11.CKA_LABEL})
	assert.Equal(t, errClosed, err)
}
