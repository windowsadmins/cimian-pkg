# Cimian Pkg

A standalone Windows package builder. Define your package in a `build-info.yaml`, add payload files and PowerShell scripts, and `cimipkg` produces signed, versioned `.msi` or `.nupkg` packages — no WiX Toolset required.

Prebundled in [Cimian](https://github.com/windowsadmins/cimian) for enterprise software deployment.

## Why `cimipkg`?

Building an MSI shouldn't require learning WiX XML schemas and a compiler toolchain. Enterprise environments need signed packages with install scripts, but the existing tooling makes that painful — especially when you're managing dozens or hundreds of packages across an organization.

`cimipkg` takes the same approach as [munkipkg](https://github.com/munki/munki-pkg) on macOS: a simple directory layout, a build-info manifest, and a single command to build. If you've used munkipkg, this will feel familiar.

The project structure is the source of truth. Keep your package directories in version control and you have a complete, auditable library of every management package your team has built — not just the binaries, but the scripts, metadata, and signing configuration that produced them.

See also the companion [pkg-inspector](https://github.com/windowsadmins/pkg-inspector) for inspecting the contents of built `.msi` and `.nupkg` packages.

## Installation

### Pre-built binaries

Download from [Releases](https://github.com/windowsadmins/cimian-pkg/releases) (x64 and arm64). Also ships with the [CimianTools](https://github.com/windowsadmins/cimian) build.

### Build from source

```bash
dotnet publish -c Release -r win-x64
dotnet publish -c Release -r win-arm64
```

## Quick Start

```bash
# Create a new project scaffold
cimipkg --create my-package

# Build an MSI (default)
cimipkg my-package

# Build with verbose output
cimipkg --verbose my-package
```

## Project Structure

```
my-package/
├── build-info.yaml    # Package metadata (required)
├── payload/           # Files to install (optional)
├── .env               # Environment variables for signing + scripts (optional, gitignored)
└── scripts/           # PowerShell install/uninstall scripts (optional)
    ├── preinstall.ps1     # Runs before payload is copied
    ├── postinstall.ps1    # Runs after payload is copied
    └── uninstall.ps1      # Runs when the package is removed
```

Scripts are numbered for ordering (`preinstall01.ps1`, `preinstall02.ps1`, etc.) and combined into a single action per phase at build time.

## build-info.yaml

```yaml
product:
  name: MyApp
  version: 2025.12.09
  developer: MyCompany
  identifier: com.mycompany.myapp
  description: My application package
install_location: C:\Program Files\MyApp
postinstall_action: none
signing_certificate: ${SIGNING_CERT_SUBJECT}
signing_thumbprint: ${SIGNING_CERT_THUMBPRINT}
```

### MSI-specific fields

```yaml
# Optional: explicit UpgradeCode (otherwise derived deterministically from identifier)
upgrade_code: "{GUID}"

# Optional: additional MSI properties
msi_properties:
  CUSTOM_PROP: "value"
```

### Placeholders

`product.name`, `version`, `identifier`, `description` and `architecture`, plus `install_location`, `install_arguments`, `uninstall_arguments`, `upgrade_code`, `key_path`, `signing_certificate` and `signing_thumbprint`, can contain `${NAME}` placeholders, resolved in order:

1. **Built-in tokens**: `${TIMESTAMP}` (`YYYY.MM.DD.HHMM`), `${DATE}`, `${DATETIME}`, `${version}`
2. **`.env` file** in the project directory (or pass `--env <path>`)
3. **Process environment variables**
4. **Unresolved** placeholders are left literal (fail-soft)

#### Keeping signing details out of source control

```yaml
# build-info.yaml (committed)
signing_thumbprint: ${SIGNING_CERT_THUMBPRINT}
signing_certificate: ${SIGNING_CERT_SUBJECT}
```

```sh
# .env (gitignored)
SIGNING_CERT_THUMBPRINT=1423F241DFF85AD2C8F31DBD70FB597DAC85BA4B
SIGNING_CERT_SUBJECT=YourOrganization Enterprise Certificate
```

CLI flags (`--sign-thumbprint`, `--sign-cert`) override anything resolved from YAML or env. The same `.env` file also injects variables into install/uninstall scripts at build time.

## MSI

```bash
cimipkg <project-directory>
cimipkg --sign-cert "My Certificate" <project-directory>
```

The default output format. Builds native Windows Installer packages through msi.dll — no WiX or `msiexec` needed at build time.

### What cimipkg does

1. Creates MSI tables (Property, Directory, Component, File, Media, Feature, etc.)
2. Embeds payload files in a compressed CAB archive
3. Stores each PowerShell script in the Binary table and runs it through an exe custom action that launches PowerShell directly — no VBScript, so packages install on Windows images without the VBScript feature
4. **Authenticode-signs embedded scripts** if a signing certificate is configured — the temp `.ps1` written at install time already carries a valid signature, preventing EDR/AV false positives
5. Stores the full `build-info.yaml` in the `CIMIAN_PKG_BUILD_INFO` MSI property for metadata round-trip
6. Generates a deterministic `UpgradeCode` from the product identifier (stable across versions)
7. Signs the MSI with the configured certificate

### Runtime behavior

- Custom actions **auto-detect PowerShell 7** (`pwsh.exe`) at install time, falling back to PowerShell 5.1
- Scripts should stay 5.1-compatible, but `#Requires -Version 7` works when pwsh is installed
- The resulting MSI can be installed by `msiexec`, MDM systems, or [sbin-installer](https://github.com/windowsadmins/sbin-installer)

### Install model: stateless deployer (read this before touching MsiBuilder)

cimipkg MSIs are **stateless deployers**, not managed MSI products. The contract is
deliberately the same as `pkgbuild` + `/usr/sbin/installer` on macOS (the model
[munki-pkg](https://github.com/rodchristiansen/munki-pkg) targets): **every time the
package is installed, it runs the preinstall script (if present), copies the payload
to its destination (if present), and runs the postinstall script (if present). That's
it. Consistently, every install.**

To honour that on Windows, cimipkg sets what Windows genuinely needs and **deliberately
avoids Windows Installer's stateful machinery** — major-upgrade version gating, repair,
and `REINSTALL`:

- **Scripts run on every install.** preinstall/postinstall/uninstall are custom actions
  conditioned only on install-vs-uninstall (`NOT REMOVE="ALL"` / `REMOVE="ALL"`), never
  on component or version state — so preinstall and postinstall fire on every `msiexec /i`,
  fresh or repeat. The uninstall script is also skipped when a newer build replaces the
  package (`NOT UPGRADINGPRODUCTCODE`).
- **No `REINSTALL` / no repair.** cimipkg never forces `REINSTALL=ALL` to re-lay payload.
  `REINSTALL` is Windows Installer's *repair* path: on any machine with **SecureRepair**
  active (default on modern Windows) the repair is validated against the original install
  source, and a managed client that installs from an ephemeral cache won't have it — so
  the repair aborts the whole install with **1603** (or **1625** out of an elevated
  context). That is exactly the stateful machinery this tool exists to avoid. **Do not
  reintroduce a `SetReinstallAll`/`REINSTALL` custom action.**
- **Payload is authoritative per version.** "Copies the payload" is realised as *ensure
  the payload is present*: files with no version resource of their own carry a synthetic
  `File.Version` (the package version; versioned binaries keep theirs), `REINSTALLMODE=amus`
  is set, and supersede gives every new version a fresh install, so a *new* build overwrites
  whatever is on disk. A byte-identical re-run of the *same* version is a harmless no-op (the files
  are already there) — nothing changed, so nothing is re-copied, and we never invoke repair
  to force a redundant copy.
- **No duplicate ARP clutter.** A deterministic `UpgradeCode` (UUIDv5 of `identifier`,
  stable across versions) plus `FindRelatedProducts` + `RemoveExistingProducts` means each
  install supersedes any previously-installed build of the same product — so machines end
  up with exactly one entry in Add/Remove Programs instead of dozens of stacked copies.
  This is the *only* upgrade-table machinery cimipkg uses, and it exists solely to keep the
  registration clean — it does **not** gate scripts or payload.

Net: an install always performs the three steps and never invokes the maintenance/repair
engine. If you change `MsiBuilder`, preserve this — any change must move *toward* "just
runs the three steps every time," never toward MSI's stateful upgrade/repair behavior.

### Script mapping

| Project script | MSI custom action |
|---|---|
| `preinstall*.ps1` | Runs before payload copy |
| `postinstall*.ps1` | Runs after payload copy |
| `uninstall.ps1` | Runs on a standalone uninstall (`REMOVE="ALL"`), not when a newer build replaces the package |

### Version handling

MSI requires `major.minor.build` format (0-255, 0-255, 0-65535). Date-based versions (year 2000-2100) are automatically converted to `YY.month.(day*100+hour)`: `2026.04.05.1423` becomes `26.4.514`. The minute component is dropped to stay within the build-field limit. The original version is preserved in the `CIMIAN_PKG_FULL_VERSION` MSI property.

## nupkg

```bash
cimipkg --nupkg <project-directory>
```

Builds Chocolatey-compatible NuGet packages from the same project structure.

### Script mapping

| Project script | nupkg file |
|---|---|
| `preinstall*.ps1` | `chocolateyBeforeModify.ps1` |
| `postinstall*.ps1` | `chocolateyInstall.ps1` |
| `uninstall.ps1` | `chocolateyUninstall.ps1` |

**Chocolatey limitation:** `chocolateyBeforeModify.ps1` only runs on upgrade or uninstall — not on fresh install. This is a Chocolatey engine limitation. [sbin-installer](https://github.com/windowsadmins/sbin-installer) does not have this limitation and runs it unconditionally.

## Intune (.intunewin)

```bash
# Wrap an MSI for Intune
cimipkg --intunewin <project-directory>

# Wrap a nupkg for Intune
cimipkg --nupkg --intunewin <project-directory>
```

Generates `.intunewin` packages for Microsoft Intune deployment. Works with both `.msi` and `.nupkg` output formats. Requires `IntuneWinAppUtil.exe` on PATH.

For MSI, the `.msi` is used directly as the setup file. For nupkg, a Chocolatey wrapper `Install.ps1` is generated.

## CI/CD

The post-build `cimiimport` prompt is automatically skipped when stdin is non-interactive (CI runners, piped input, IDE run-configs). Use `--skip-import` to suppress it explicitly in other contexts.

## Documentation

The [wiki](https://github.com/windowsadmins/cimian-pkg/wiki) is published from the [`wiki/`](wiki) folder. Change a page there by pull request; edits made directly on the wiki are overwritten.

## License

MIT License — see [LICENSE](LICENSE).
