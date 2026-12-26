# Coming from munkipkg

If you have built macOS packages with
[munkipkg](https://github.com/munki/munki-pkg), cimipkg will feel familiar: a
project directory in version control, a manifest, a payload tree, scripts, and
one command. This page maps the concepts and then lists where the two genuinely
diverge — read the second half, because the divergences are where packages break.

## Concept map

| munkipkg | cimipkg |
|---|---|
| `munkipkg <project>` | `cimipkg <project>` |
| `munkipkg --create <project>` | `cimipkg --create <project>` |
| `build-info.plist` / `.json` / `.yaml` | `build-info.yaml` only |
| `payload/` | `payload/` |
| `scripts/preinstall` | `scripts/preinstall*.ps1` |
| `scripts/postinstall` | `scripts/postinstall*.ps1` |
| — | `scripts/uninstall*.ps1` |
| `build/` | `build/` |
| `identifier` | `product.identifier` |
| `version` | `product.version` |
| `name` | `product.name` |
| `install_location` | `install_location` |
| `signing_info` | `signing_certificate` / `signing_thumbprint` |
| `MUNKIPKG_*` environment variables | `CIMIPKG_*` environment variables |
| `.pkg` output | `.msi` output (default) |
| `pkgbuild` + `/usr/sbin/installer` | Windows Installer, written through cimipkg's own `msi.dll` interop layer |
| `pkgutil --expand` | [pkg-inspector](https://github.com/windowsadmins/pkg-inspector) |
| Munki `pkginfo` | Cimian pkginfo, produced by `cimiimport` |

## The shared contract

cimipkg deliberately targets the same install semantics `pkgbuild` plus
`/usr/sbin/installer` gives you:

> Every install runs preinstall, copies the payload, runs postinstall.
> Consistently, every time.

On macOS you get that for free — flat packages have no upgrade state machine.
On Windows, Windows Installer has an elaborate one, and cimipkg spends real
effort *not* using it. Scripts are conditioned only on install-versus-uninstall,
never on component or version state. The repair path is never invoked. The only
upgrade-table machinery present exists to keep Add/Remove Programs from
accumulating one entry per build.

If you take one thing across: a cimipkg MSI is a deployer, not a managed
product. Treat it the way you treat a `.pkg`.

## Where they diverge

### The manifest is YAML, and only YAML

There is no `build-info.plist` and no `build-info.json`. `build-info.yaml` is
the only filename checked and the only format parsed. Unrecognized keys are
ignored silently, so a misspelled key is a no-op rather than an error.

Only `product.name` and `product.identifier` are required. `product.version`
defaults to `1.0.0`.

### Scripts are PowerShell, and they are numbered

`preinstall` and `postinstall` are globs — `preinstall*.ps1` — sorted by
filename and **concatenated into a single script per phase**. That means:

- `preinstall01-stop.ps1` and `preinstall02-clean.ps1` run in one PowerShell
  process and share scope.
- An `exit 1` anywhere in the phase ends the whole phase.
- Only `.ps1` files directly in `scripts/` are hooks. Subdirectories are not
  searched, and `.cmd`/`.bat` files are not hooks.

There is no shebang and no per-script interpreter choice. The runtime is
resolved on the endpoint: PowerShell 7 if installed at the standard path,
otherwise Windows PowerShell 5.1. Write 5.1-compatible scripts.

### The script arguments are gone; use variables instead

macOS installer scripts receive `$1` (package path), `$2` (destination) and
`$3` (target volume). cimipkg scripts receive none of that. Instead:

| macOS | cimipkg |
|---|---|
| `$3` / `$DSTVOLUME` | `$payloadRoot`, or `$env:CIMIAN_INSTALLDIR` |
| `$2` (install location) | `$installLocation` — an alias of the same value |
| — | `$env:CIMIAN_PHASE` — `install` or `uninstall` |
| — | `$env:CIMIAN_VERSION` — the MSI product version |

`$payloadRoot`, `$payloadDir` and `$installLocation` are three names for one
value. Use `$payloadRoot`.

Also: **the working directory is not set**. On macOS you can usually get away
with relative paths; here you cannot. Build every path from `$payloadRoot` or
use absolute paths.

### install_location takes an absolute Windows path

As on macOS, `install_location` is a real path and the payload lands there. It
must be an absolute drive path; a relative one fails the build.

```yaml
install_location: C:\Tools\Acme
```

Paths under Program Files, Program Files (x86) and ProgramData use the Windows
Installer folder properties; other paths are rooted on their own drive. For
anything under a user profile, leave `install_location` empty so the payload
stages to a temp directory, and copy it from your postinstall using
`$payloadRoot`.

### Payload-free packages behave differently

A macOS package with no payload is unremarkable. On Windows, an MSI with nothing
to install gets short-circuited by the installer engine, so cimipkg writes a
registry marker component to give the sequence something to do. The marker is
`HKLM\SOFTWARE\Cimian\Packages` value `ScriptPackage` — shared across all
script-only cimipkg packages, so do not use it to detect a specific product.

### Versions are converted, and the conversion is lossy

Windows Installer's `ProductVersion` is three fields capped at 255/255/65535. A
date-time version like `2026.09.03.1417` cannot fit, so it is compressed —
typically to `26.9.314`, dropping the minute. Two builds in the same hour can
share an MSI `ProductVersion`.

The original string survives in the filename and in the
`CIMIAN_PKG_FULL_VERSION` property. Read that, not `ProductVersion`, when you
want the real version. See [Versioning](Versioning).

### Placeholders exist, and they fail quietly

munkipkg does not substitute variables into scripts. cimipkg does: `${NAME}`
placeholders are replaced at build time from a `.env` file and `CIMIPKG_`-prefixed
environment variables.

Two rules to internalize:

- Only `${NAME}` is substituted. Bare `$NAME` is never touched — deliberately,
  because rewriting bare PowerShell variables with build-agent values once
  corrupted every embedded script into an install-time 1603.
- **An unresolved placeholder is left literal and the build succeeds.** There is
  no strict mode. Since `${NAME}` is itself valid PowerShell, the shipped script
  parses and runs with a `$null` value. Gate this in your pipeline; see
  [Variable Substitution](Variable-Substitution).

### There is an uninstall hook

macOS flat packages have no uninstall concept — Munki handles removal through
receipts and `removal_method`. cimipkg MSIs have a real `uninstall*.ps1` hook
that runs on `msiexec /x`.

Two behaviours to note. It does **not** run when a newer build supersedes this
one — only an explicit removal triggers it. And a non-zero exit from it is
ignored, so a broken uninstall script cannot wedge a removal.

### Rebuilds are not reproducible

`ProductCode` and the MSI package code are freshly generated on every build.
`UpgradeCode` and every `ComponentId` are deterministic (UUIDv5 over
`product.identifier`), so those are safe to depend on.

**Never pin a `ProductCode`** in a detection rule, pkginfo, or uninstall script.
Detect on `UpgradeCode`, on `CIMIAN_PKG_IDENTIFIER`, or on an installed file.

### Signing signs more than the artifact

If a certificate is configured, cimipkg signs the combined script for each phase
*before* embedding it, so the temp `.ps1` written at install time already carries
a signature block. This is not cosmetic — an unsigned PowerShell script running
out of `%TEMP%` under `msiexec` is a textbook malicious pattern and a reliable
source of EDR false positives.

Signing the embedded scripts is best-effort (a failure logs a warning and embeds
unsigned); signing the MSI itself is fatal on failure.

### A pending reboot blocks the install

Every cimipkg MSI carries a launch condition that aborts if
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`
exists. There is no macOS equivalent. It fails fast with a clear message rather
than letting `msiexec` stumble into a half-applied state. Disable it at build
time with `CIMIAN_PKG_DISABLE_LAUNCH_CONDITIONS=1` if you must.

### The nupkg format has a hook gap

If you build `--nupkg` and deploy through Chocolatey,
`chocolateyBeforeModify.ps1` — where your `preinstall*.ps1` scripts land —
**only runs on upgrade or uninstall, never on a fresh install**. That is a
Chocolatey engine limitation. It is the strongest single argument for using the
default MSI output, where preinstall runs on every install.

## Migration checklist

Porting an existing munkipkg project:

1. Convert `build-info.plist` to `build-info.yaml`, nesting `name`, `version`,
   `identifier`, `developer` and `description` under a `product:` block.
2. Check that `install_location` is an absolute Windows path, or empty it and
   copy from a postinstall.
3. Rewrite `preinstall`/`postinstall` shell scripts as `.ps1`. Replace `$3` with
   `$payloadRoot`. Remove any assumption about the working directory.
4. Add an explicit `exit 0` at the end of each script that should not fail the
   install, and wrap optional work in `try`/`catch`.
5. Decide whether you need an `uninstall.ps1`.
6. Set `signing_certificate` or `signing_thumbprint`, using a `${...}`
   placeholder plus a gitignored `.env`.
7. Add a pipeline check for unresolved `${...}` placeholders.
8. Build, install with `msiexec /i ... /l*v`, and read
   `%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\postinstall.log`.
