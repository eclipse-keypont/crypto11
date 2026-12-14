<!--
SPDX-FileCopyrightText: 2026 Thales Group and the crypto11 Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
SPDX-License-Identifier: MIT
-->

# Testing

## Disabling tests

To disable specific tests, set the environment variable `CRYPTO11_SKIP=<flags>` where `<flags>` is a comma-separated
list of the following options:

* `CERTS` - disables certificate-related tests. Needed for AWS CloudHSM, which doesn't support certificates.
* `OAEP_LABEL` - disables RSA OAEP encryption tests that use source data encoding parameter (also known as a 'label'
  in some crypto libraries). Needed for AWS CloudHSM.
* `DSA` - disables DSA tests. Needed for AWS CloudHSM (and any other tokens not supporting DSA).

## Test configuration

The test suite never reads a tracked file. Configuration is resolved in three layers, each
overriding the one before:

1. **compiled-in defaults** — `TokenLabel: "crypto11-test"`, `Pin: "1234"`, and *no* module path
2. **a git-ignored JSON file** — `crypto11.config.json.local`, then `crypto11.config.json`, or
   whatever `CRYPTO11_CONFIG_FILE` points at
3. **environment variables**

Two families, by design: **`PKCS11_*` says which token to talk to** (each maps onto a `Config`
field), **`CRYPTO11_*` controls how the test harness behaves**.

| Variable | Meaning |
| --- | --- |
| `PKCS11_MODULE` | absolute path to the PKCS#11 `.so`; `~` and `$VARS` are expanded |
| `PKCS11_PIN` | `CKU_USER` PIN |
| `PKCS11_TOKEN_LABEL` | `CKA_LABEL` of the token |
| `PKCS11_TOKEN_SERIAL` | select by serial instead of label |
| `PKCS11_SLOT` | select by slot number instead of label |
| `CRYPTO11_CONFIG_FILE` | override which local file is read |
| `CRYPTO11_PROVISION` | set to `0` to never create ephemeral tokens (see below) |
| `CRYPTO11_SKIP` | per-feature skip flags for tokens that misreport support |

Environment last is deliberate: CI configures a run without writing anything into the working
tree, and your local file never has to be edited to match a runner.

To get started, copy one of the templates — both copies are git-ignored:

```sh
cp .env.template .env                     # environment variables
$EDITOR .env                              # set PKCS11_MODULE
```

or, if you prefer a config file:

```sh
cp crypto11.config.json.template crypto11.config.json.local
$EDITOR crypto11.config.json.local        # set "Path" to your module
```

`.env` is not read automatically — `go test` does not source it. Load it yourself:

```sh
set -a; . ./.env; set +a
go test ./...
```

or point your editor at it (in VS Code, `"go.testEnvFile": "${workspaceFolder}/.env"`).

**Put literal values in `.env`, not shell expressions.** Sourcing it in a shell expands `$HOME`,
but a dotenv loader — VS Code's `go.testEnvFile` among them — reads the file as plain `key=value`
and hands over `$HOME/...` with the `$` still in it. The harness expands `$VARS` and a leading `~`
as a safety net, but a literal path is what works under every loader. `.env` is git-ignored, so
there is nothing to leak by being explicit.

The module path must be **absolute**. A relative path would let the dynamic linker resolve it
against `LD_LIBRARY_PATH` or the working directory, and a PKCS#11 module is arbitrary native code
that runs the moment it is loaded — so a relative path is rejected rather than resolved.

`PKCS11_TOKEN_LABEL`, `PKCS11_TOKEN_SERIAL` and `PKCS11_SLOT` are mutually exclusive —
PKCS#11 accepts exactly one way to select a token, so setting one clears the other two.

With no module configured anywhere, `go test ./...` narrows to the fuzz targets and passes; a
clean clone needs no setup to be green.

### Ephemeral tokens, and when not to create them

When `PKCS11_MODULE` is set, `TestMain` provisions three throwaway tokens in a temp directory and
points the suite at them, so a SoftHSM run is turnkey. Provisioning calls `C_InitToken`.
`SOFTHSM2_CONF` confines SoftHSM to that temp directory, but a module that ignores it — AWS
CloudHSM, nCipher nShield, a TPM — **would be initialised in place**.

So when you point `PKCS11_MODULE` at anything that is not a throwaway SoftHSM, turn provisioning
off and select the token you already have:

```sh
CRYPTO11_PROVISION=0 PKCS11_MODULE=/opt/nfast/toolkits/pkcs11/libcknfast.so \
  PKCS11_TOKEN_LABEL=my-token go test ./...
```

> **Never commit a module path or a PIN.** `crypto11.config.json`, `crypto11.config.json.local`
> and any other `*.local` file are git-ignored. Only `crypto11.config.json.template`, which
> contains placeholders, is tracked.

## Testing with SoftHSMv3 (recommended)

[SoftHSMv3](https://github.com/pqctoday-org/pqctoday-hsm) supports PKCS#11 v3.2 and is required for
ML-KEM and other post-quantum tests. Token provisioning is fully automated:

```sh
PKCS11_MODULE=/path/to/libsofthsmv3.so go test ./...
```

Override the user PIN (default `1234`):

```sh
PKCS11_MODULE=/path/to/libsofthsmv3.so PKCS11_PIN=mypin go test ./...
```

`TestMain` in `setup_test.go` creates three ephemeral tokens (`crypto11-test`, `token1`, `token2`)
via the PKCS#11 API, exports the `PKCS11_*` variables that point at them, runs all tests, then
cleans up. No external tools or manual token setup are required, and **nothing is written into the
working tree** — so an interrupted run cannot leave your module path or PIN in a file git would
offer to commit.

DSA, DES3, PSS, and HMAC are not supported by SoftHSMv3 and those tests are automatically skipped.

## Debugging one test

There is no cross-test interference to work around: `TestMain` provisions ephemeral tokens, so a
single test is selected with plain `go test`:

```sh
go test -run TestBlockMode ./...
```

Under a debugger:

```sh
dlv test --headless --listen=:2345 --api-version=2 --accept-multiclient -- -test.run TestBlockMode
```

## Testing with AWS CloudHSM

A minimal configuration file for CloudHSM will look like this:

```json
{
  "Path": "/opt/cloudhsm/lib/libcloudhsm_pkcs11_standard.so",
  "TokenLabel": "cavium",
  "Pin": "username:password",
  "UseGCMIVFromHSM": true
}
```

To run the test suite you must skip unsupported tests:

```sh
CRYPTO11_SKIP=CERTS,OAEP_LABEL,DSA go test -v
```

Be sure to take note of the supported mechanisms, key types and other idiosyncrasies described at
https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-library.html. Here's a collection of things we
noticed when testing with the v2.0.4 PKCS#11 library:

- 1024-bit RSA keys don't appear to be supported, despite what `C_GetMechanismInfo` tells you.
- The `CKM_RSA_PKCS_OAEP` mechanism doesn't support source data. I.e. when constructing a `CK_RSA_PKCS_OAEP_PARAMS`,
  one must set `pSourceData` to `NULL` and `ulSourceDataLen` to zero.
- CloudHSM will generate it's own IV for GCM mode. This is described in their documentation, see footnote 4 on
  https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html.
- It appears that `CKA_ID` values must be unique, otherwise you get a `CKR_ATTRIBUTE_VALUE_INVALID` error.
- Very rapid session opening can trigger the following error:
  ```text
  C_OpenSession failed with error CKR_ARGUMENTS_BAD : 0x00000007
  HSM error 8c: HSM Error: Already maximum number of sessions are issued
  ```

## Testing with SoftHSM2

[SoftHSMv2](https://github.com/softhsm/SoftHSMv2) covers all classical algorithms but does **not**
support ML-KEM or other PKCS#11 v3.2 mechanisms (those tests will be skipped automatically via
`skipIfMechUnsupported`).

To set up a slot:

```sh
$ cat softhsm2.conf
directories.tokendir = /path/to/crypto11/tokens
objectstore.backend = file
log.level = INFO
$ mkdir tokens
$ export SOFTHSM2_CONF=`pwd`/softhsm2.conf
$ softhsm2-util --init-token --slot 0 --label test
=== SO PIN (4-255 characters) ===
Please enter SO PIN: ********
Please reenter SO PIN: ********
=== User PIN (4-255 characters) ===
Please enter user PIN: ********
Please reenter user PIN: ********
The token has been initialized.
```

The configuration goes in `crypto11.config.json.local` (git-ignored — see
[Test configuration](#test-configuration)):

```json
{
  "Path": "/usr/lib/softhsm/libsofthsm2.so",
  "TokenLabel": "test",
  "Pin": "password"
}
```

or, equivalently, with no file at all:

```sh
PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so PKCS11_TOKEN_LABEL=test CRYPTO11_PROVISION=0 go test ./...
```

OAEP is only partial and HMAC is unsupported on SoftHSMv2, so expect test skips.

## Testing with nCipher nShield

In all cases, it's worth enabling nShield PKCS#11 log output:

```sh
export CKNFAST_DEBUG=2
```

To protect keys with a 1/N operator cardset:

```json
{
  "Path" : "/opt/nfast/toolkits/pkcs11/libcknfast.so",
  "TokenLabel": "rjk",
  "Pin" : "password"
}
```

You can also identify the token by serial number, which in this case
means the first 16 hex digits of the operator cardset's token hash:

```json
{
  "Path" : "/opt/nfast/toolkits/pkcs11/libcknfast.so",
  "TokenSerial": "1d42780caa22efd5",
  "Pin" : "password"
}
```

A card from the cardset must be in the slot when you run `go test`.

To protect keys with the module only, use the 'accelerator' token:

```json
{
  "Path" : "/opt/nfast/toolkits/pkcs11/libcknfast.so",
  "TokenLabel": "accelerator",
  "Pin" : "password"
}
```

(At time of writing) GCM is not implemented, so expect test skips.

## Testing with a TPM and PKCS11

You must know that tpm2-pkcs11 is much more limited than other libraries like softhsm2 for cryptographic operations.  
The absence of the `C_GenerateKey` function in the tpm2-pkcs11 library is one example of the limitations.  
However, some of the tests have been modified to support the tpm2-pkcs11 library's specificities.

To test with a TPM, you need to :

- install a virtual TPM or use a TPM on your machine
- install the `libtpm2_pkcs11` library
- create all the keys you need for the unit tests in the TPM (since C_Generate key is not supported)

Configure :

```json
{
  "Path": "/usr/lib/x86_64-linux-gnu/libtpm2_pkcs11.so.1",
  "TokenLabel": "mylabel",
  "Pin": "mypin"
}
```

Fine tune the unit tests to use the keys you created in the previous step.  
Beware that a lot of unit tests may fail otherwise. You must fine-tune your usecase for a TPM usage.

