# Configuration

The single configuration file is `build-info.yaml` in the project root. It is
parsed with an underscored naming convention and unmatched properties are
ignored, so an unrecognized key is silently accepted rather than failing the
build — check your spelling, because a typo'd key is a no-op.

There is no `build-info.plist` and no `build-info.json`. YAML only.

## Complete example

```yaml
product:
  name: AcmeAgent
  version: ${TIMESTAMP}
  developer: Acme Corporation
  identifier: com.acme.agent
  description: Acme endpoint agent and its scheduled tasks
  url: https://www.example.com/acme-agent
  copyright: Copyright (c) 2026 Acme Corporation
  license: https://www.example.com/licenses/acme-agent
  tags:
    - agent
    - monitoring

install_location: C:\Program Files\AcmeAgent

signing_certificate: ${SIGNING_CERT_SUBJECT}
signing_thumbprint: ${SIGNING_CERT_THUMBPRINT}

category: Utilities
minimum_os_version: "10.0.19045"
key_path: AcmeAgent.exe

upgrade_code: "{7C6F1F0E-9C6E-5C2E-8F3E-1B0D9A4C5E22}"
supersedes:
  - "{0F5A2B31-88C2-4D77-9E62-5A1C3D9B4A10}"

msi_properties:
  ACME_CHANNEL: stable
```

## `product` block

Everything about the software itself. `product` is the only required top-level
block.

| Key | Type | Required | Default | Effect |
|---|---|---|---|---|
| `name` | string | **Yes** | — | Package filename stem, MSI `ProductName`, summary-info `Subject`, nuspec `<title>`, and the per-package log directory name. Empty → build fails with `product.name is required in build-info.yaml` |
| `version` | string | No | `1.0.0` | Package version. See [Versioning](Versioning) for accepted formats and normalization |
| `identifier` | string | **Yes** | — | Reverse-DNS unique id. Seeds the deterministic `UpgradeCode` and every `ComponentId`; written to the `CIMIAN_PKG_IDENTIFIER` MSI property; is the nuspec `<id>`. Empty → build fails with `product.identifier is required in build-info.yaml` |
| `developer` | string | No | `Unknown` in the MSI, `Cimian` in summary info | MSI `Manufacturer`, summary-info `Author`, nuspec `<authors>`/`<owners>` |
| `description` | string | No | See effect | MSI `ARPCOMMENTS` (omitted when empty) and summary-info `Comments` (default `<name> installer`); nuspec `<description>` (default `<name> package`) |
| `architecture` | string | No | `x64` | `arm64` or `aarch64` builds an `Arm64` MSI; anything else builds `x64` |
| `url` | string | No | — | MSI `ARPURLINFOABOUT`; nuspec `<projectUrl>` |
| `copyright` | string | No | — | nuspec `<copyright>` only. Not written to the MSI |
| `license` | string | No | — | nuspec `<licenseUrl>` only. Not written to the MSI |
| `tags` | list of strings | No | — | nuspec `<tags>`, space-joined. Not written to the MSI |
| `installer_type` | string | No | — | Marks the package as installer-type for `--nupkg` generation. Recognized values `msi` and `exe`; anything else falls through to a generic default. **Has no effect on MSI builds** |

`name`, `identifier`, `version`, `description` and `architecture` are
placeholder-expanded. The
remaining `product` keys are not.

## Payload and install

| Key | Type | Required | Default | Effect |
|---|---|---|---|---|
| `install_location` | string | Conditionally | — | Destination for `payload/`. Empty means installer-type: payload is staged to a temp directory. Required for `--nupkg` when a payload exists and the package is not installer-type; otherwise optional. See [Project Layout](Project-Layout) for how paths are mapped |
| `postinstall_action` | string | No | `none` | One of `none`, `logout`, `restart`/`reboot`, `shutdown`. **nupkg only** — it emits an advisory `Write-Host` line; cimipkg never reboots or logs anyone out itself. Ignored entirely for MSI |

## Installer-wrapper keys (nupkg only)

These are consumed only by the generated Chocolatey scripts. They are carried
into the MSI's embedded manifest as metadata but change nothing about how an MSI
installs.

| Key | Type | Default | Effect |
|---|---|---|---|
| `install_arguments` | string | `/qn /norestart ALLUSERS=1` for `installer_type: msi`, `/S /silent` for `exe`, `/S` otherwise | Arguments passed to the vendor installer found in `payload/` |
| `uninstall_arguments` | string | `/qn /norestart` for msi, `/S /silent /uninstall` for exe, `/S` otherwise | Arguments passed to the vendor uninstaller |
| `valid_exit_codes` | string | `0,3010` | Comma-separated list of installer exit codes treated as success. Emitted verbatim into a PowerShell array literal |
| `software_detection` | string | — | Display-name substring searched in both 32- and 64-bit `Uninstall` registry hives to locate the vendor `UninstallString`. Without it the generated uninstall script only prints a warning |
| `override_uninstall_script` | bool | `false` | When true and `scripts/uninstall.ps1` exists, that script *replaces* the generated uninstall logic instead of being appended to it |

## MSI keys

| Key | Type | Default | Effect |
|---|---|---|---|
| `upgrade_code` | GUID string | Derived | Pins the MSI `UpgradeCode`. Omit it and cimipkg derives a UUIDv5 from `product.identifier`, stable across every build of that identifier. A malformed value throws |
| `supersedes` | list of GUID strings | — | Extra `Upgrade` table rows. Each listed family is found and removed during this package's install. Use it when `product.identifier` changed and the derived `UpgradeCode` moved with it — otherwise the old product lingers in Add/Remove Programs forever. A non-GUID entry fails the build with `build-info 'supersedes' contains a value that is not a GUID` |
| `msi_properties` | map of string → string | — | Written verbatim into the MSI `Property` table. `SecureCustomProperties` is special-cased: your semicolon-delimited list is unioned with the mandatory `PREVIOUSVERSIONSINSTALLED` rather than colliding on the primary key |

## Signing keys

| Key | Type | Default | Effect |
|---|---|---|---|
| `signing_certificate` | string | — | Certificate subject substring, passed to `signtool /n` |
| `signing_thumbprint` | string | — | Certificate SHA-1 thumbprint, passed to `signtool /sha1`. Takes precedence over the subject when both are set |

`--sign-cert` and `--sign-thumbprint` on the command line each override their
own field. `--sign-cert` does not displace a thumbprint set in
`build-info.yaml`; pass `--sign-thumbprint`. Both fields are placeholder-expanded, which is the intended
way to keep certificate details out of source control — see
[Variable Substitution](Variable-Substitution) and [Signing](Signing).

## Metadata-only keys

These are parsed, placeholder-expanded where noted, and serialized into the
embedded `CIMIAN_PKG_BUILD_INFO` manifest so downstream tooling can read them
back off a built MSI. cimipkg itself takes no action on them.

| Key | Type | Notes |
|---|---|---|
| `category` | string | Free-text grouping label |
| `icon` | string | URL. Used as nuspec `<iconUrl>` for `--nupkg`; metadata only for MSI |
| `minimum_os_version` | string | Not enforced by any launch condition cimipkg writes |
| `blocking_applications` | list of strings | Not enforced by cimipkg. Consumed by the managing client |
| `key_path` | string | Names the primary installed binary for a managing client's install verification. Either relative to `install_location` (`bin\app.exe`) or absolute. Placeholder-expanded |
| `signature` | block | Written *by* the build for `--pkg` packages, not authored by you. Contains algorithm, certificate details, content hash, signed hash and timestamp |

## What is not configurable

Several behaviours that look like they should be settings are fixed:

- Reboots are always suppressed (`REBOOT=ReallySuppress`,
  `MSIRESTARTMANAGERCONTROL=Disable`) regardless of `postinstall_action`.
- `ALLUSERS=1`, `ARPNOREPAIR=1`, `ARPNOMODIFY=1`, `REINSTALLMODE=amus`,
  `MSIFASTINSTALL=7` and `MsiLogging=voicewarmup` are always set.
- The pending-reboot launch condition is always written unless disabled through
  a build-time environment variable (see [CLI Reference](CLI-Reference)).
- The MSI platform is `x64;1033`, or `Arm64;1033` when `product.architecture`
  is `arm64`. There is no 32-bit output.
- Compression is always MSZIP.

## Environment variables that change the build

These are read from the build host's process environment, not from
`build-info.yaml`.

| Variable | Value | Effect |
|---|---|---|
| `CIMIAN_PKG_SKIP_SCRIPT_VALIDATION` | `1` | Skip the pack-time PowerShell parse check on embedded scripts |
| `CIMIAN_PKG_DISABLE_LAUNCH_CONDITIONS` | `1` | Omit the pending-reboot launch condition rows. The tables are still created |
| `CIMIPKG_*` | any | Merged into the placeholder dictionary. See [Variable Substitution](Variable-Substitution) |
