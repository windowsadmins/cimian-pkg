# Signing

cimipkg signs with Authenticode via `signtool.exe`. Signing is opt-in: with no
certificate configured, the build produces an unsigned package.

## Configuring a certificate

Four sources, in precedence order. The first non-empty value wins.

| Source | Wins over |
|---|---|
| `--sign-thumbprint` / `--sign-cert` on the command line | Everything |
| `signing_thumbprint` / `signing_certificate` in `build-info.yaml` | — |
| A `${...}` placeholder in those fields resolving from `.env` | — |
| The same placeholder resolving from the process environment | — |

The last three are all just "the value of the YAML field after placeholder
expansion"; the CLI flags overwrite that value afterwards. Each flag overrides
only its own field: `--sign-cert` does not displace a thumbprint set in
`build-info.yaml`, so pass `--sign-thumbprint`.

Between subject and thumbprint, **thumbprint takes precedence**: if both are
set, `signtool /sha1 <thumbprint>` is used and the subject is ignored.

| Field | signtool argument | Matching |
|---|---|---|
| `signing_thumbprint` | `/sha1 <value>` | Exact SHA-1 thumbprint |
| `signing_certificate` | `/n "<value>"` | Substring of the certificate subject |

A subject match is a substring match, so it can be ambiguous if several
certificates in the store share a name fragment. Thumbprints are unambiguous —
prefer them for automated builds.

Every signing operation adds a timestamp:

```text
/fd SHA256 /tr http://timestamp.digicert.com /td SHA256
```

The timestamp URL is hardcoded and cannot be changed through configuration. A
build host without outbound access to it will fail to sign.

## Keeping certificate details out of git

This is the intended pattern. The manifest is committed with placeholders; the
`.env` holding real values is gitignored.

`build-info.yaml`, committed:

```yaml
signing_certificate: ${SIGNING_CERT_SUBJECT}
signing_thumbprint: ${SIGNING_CERT_THUMBPRINT}
```

`.env`, gitignored:

```text
SIGNING_CERT_SUBJECT=Contoso Enterprise Code Signing
SIGNING_CERT_THUMBPRINT=0000000000000000000000000000000000000000
```

In CI, skip the `.env` and pass the values as flags from your secret store:

```powershell
cimipkg --sign-thumbprint $env:SIGNING_THUMBPRINT --skip-import my-package
```

Note the trap: if the placeholder does not resolve, the field is left as the
literal text `${SIGNING_CERT_THUMBPRINT}`. That is non-empty, so cimipkg
believes signing is configured and calls `signtool` with garbage. See
[Variable Substitution](Variable-Substitution).

## What gets signed

### MSI builds

| Artifact | Signed | Failure behaviour |
|---|---|---|
| Each combined script (preinstall, postinstall, uninstall) before base64 embedding | Yes | Non-fatal — logged as a warning, script embedded unsigned |
| The `.msi` file itself | Yes, after the database and cabinets are complete | Fatal — the exception propagates and the build fails |

Placeholder stubs (`# No postinstall scripts`) are not signed.

Signing the embedded scripts is the point of the feature. The temp `.ps1` that
the custom action writes into `%TEMP%` at install time already carries a valid
signature block, so EDR and AV do not see an unsigned PowerShell script
executing out of a temp directory under `msiexec` — which is a textbook
malicious pattern and a reliable source of false positives.

### nupkg builds

| Artifact | Signed | Failure behaviour |
|---|---|---|
| Every `.ps1` in the generated `tools` directory | Yes, if a subject or thumbprint is set | Fatal |
| The `.nupkg` itself, via `nuget sign` | Only if a **subject** is set — thumbprint alone does not trigger it | Non-fatal — warning logged, package left unsigned |

`nuget sign` uses `-CertificateSubjectName` with the same DigiCert timestamper.

### pkg builds (deprecated)

Scripts under `scripts/` are signed, a signature block is computed over the
package contents and embedded in the archived `build-info.yaml`, and the archive
is then passed to `nuget sign` if a subject is set.

## The embedded signature block (pkg only)

For `.pkg` output, cimipkg writes a `signature` block into the copy of
`build-info.yaml` inside the archive:

```yaml
signature:
  algorithm: SHA256
  certificate:
    subject: CN=Example Signing
    issuer: CN=Example Issuing CA
    thumbprint: "0000000000000000000000000000000000000000"
    serial_number: "00000000000000000000000000000000"
    not_before: "2026-01-01T00:00:00.0000000-08:00"
    not_after: "2028-01-01T00:00:00.0000000-08:00"
  package_hash: <hex>
  content_hash: <hex>
  signed_hash: <base64>
  timestamp: "2026-09-03T21:17:33.0000000Z"
  version: "1.0"
```

The content hash is computed over every file in the package **except**
`build-info.yaml` itself, as SHA-256 per file, assembled as
`path:hash|path:hash|` with forward slashes in a case-insensitive sorted order,
then hashed again. `signed_hash` is SHA-256 of `contentHash + thumbprint`,
base64-encoded.

This is a manifest-level integrity record, not a cryptographic signature — it
binds a content hash to a certificate thumbprint but is not verifiable against
the certificate's private key. Treat the Authenticode signature on the artifact
as the real one.

Certificate details are read from the `My` store, `CurrentUser` first and then
`LocalMachine`.

## How signtool is located

cimipkg does not simply take the first `signtool.exe` on `PATH`, because that
goes wrong in practice.

1. Windows SDK directories are searched first:
   `%ProgramFiles(x86)%\Windows Kits\10\bin` then
   `%ProgramFiles%\Windows Kits\10\bin`, version directories matching `10.*` in
   descending order.
2. Within each version directory, architecture subdirectories are tried in a
   priority order derived from the **OS** architecture (not the process
   architecture): x64 hosts try `x64` then `x86`; arm64 hosts try `arm64`, `x64`,
   `x86`; x86 hosts try only `x86`.
3. Every candidate is validated by reading the PE COFF header's machine type and
   confirming the host OS can execute it. Directory names lie on damaged SDK
   installs, and a stale `arm64\signtool.exe` prepended to `PATH` on an x64 host
   would otherwise be picked silently and fail with "Machine Type Mismatch".
4. If no SDK candidate is found, `PATH` is walked with the same PE validation.

If nothing runnable is found:

```text
signtool.exe runnable on this host's OS architecture not found. Install a
Windows 10/11 SDK that includes the Signing Tools for your platform.
```

Install the "Windows SDK Signing Tools for Desktop Apps" component.

## Certificate store requirements

The signing certificate must be installed in a certificate store the build
account can read, with its private key accessible. `signtool` handles the store
lookup itself for the actual signing; cimipkg reads the store directly only when
computing the `.pkg` signature block, and there it tries `CurrentUser\My` before
`LocalMachine\My`.

A certificate in `LocalMachine\My` whose private key ACL does not grant the
build service account access will produce a `signtool` failure rather than a
"certificate not found" error. Check the private key permissions before assuming
the certificate is missing.

## Verifying a signed package

```powershell
Get-AuthenticodeSignature "build\AcmeAgent-2026.09.03.msi" | Format-List Status, SignerCertificate, TimeStamperCertificate
```

To confirm the *embedded* script carries a signature, extract the `Binary` table
row named after the action (for example `CimianPostinstall`) with an MSI table
tool, base64-decode it, and look for the signature block at the end.
