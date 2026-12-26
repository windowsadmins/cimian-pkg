# cimipkg

`cimipkg` is a Windows package builder. You describe a package as a directory —
a `build-info.yaml` manifest, an optional `payload/` tree, an optional
`scripts/` directory of PowerShell hooks — and one command turns it into a
signed, versioned `.msi` (default) or Chocolatey-compatible `.nupkg`.

It is the Windows counterpart of **[munkipkg](https://github.com/munki/munki-pkg)**.
The design contract is deliberately the same one `pkgbuild` + `/usr/sbin/installer`
gives you on macOS: every install runs the preinstall script, lays down the
payload, and runs the postinstall script — consistently, every time. On Windows
that means cimipkg builds MSI databases directly through its own interop layer
over `msi.dll` (`Services/Msi/`) and steers clear of Windows Installer's
stateful upgrade/repair machinery. There is no WiX compiler, no XML schema, and
no `msiexec` involvement at build time.

The project directory is the source of truth. Keep those directories in version
control and you have an auditable library of every management package your team
ships — the scripts and metadata, not just the binaries.

## Quick start

Download `cimipkg-win-x64.zip` from [Releases](https://github.com/windowsadmins/cimian-pkg/releases),
extract `cimipkg.exe`, and put it somewhere on `PATH`. Then scaffold a project:

```powershell
cimipkg --create my-package
```

Edit `my-package\build-info.yaml`, drop files into `my-package\payload\`, and build:

```powershell
cimipkg my-package
```

The result lands in `my-package\build\MyApp-2026.09.03.msi`. Install it with
`msiexec`:

```powershell
msiexec /i "my-package\build\MyApp-2026.09.03.msi" /qn /l*v install.log
```

## What a project looks like

```text
my-package/
├── build-info.yaml
├── .env
├── payload/
│   └── ...files installed to install_location...
├── scripts/
│   ├── preinstall.ps1
│   ├── postinstall.ps1
│   └── uninstall.ps1
└── build/
    └── MyApp-2026.09.03.msi
```

`build/` is deleted and recreated on every build. Everything else is yours and
belongs in git; `.env` should be gitignored.

## Contents

| Page | What is on it |
|---|---|
| [Installation](Installation) | Supported platforms, install methods, verification, uninstall |
| [Project Layout](Project-Layout) | The directory contract, payload staging, install-location semantics |
| [Configuration](Configuration) | Every `build-info.yaml` key, with type, default and whether it is required |
| [Variable Substitution](Variable-Substitution) | The exact `${NAME}` syntax, resolution order, and what happens when a placeholder does not resolve |
| [Scripts](Scripts) | The script hooks, interpreter, environment, working directory, exit-code handling and logs |
| [Versioning](Versioning) | Version formats accepted, how they are normalized, and the MSI three-field conversion |
| [Signing](Signing) | Certificate selection, what gets signed, `signtool` discovery |
| [Package Format](Package-Format) | Reference for the MSI cimipkg emits: tables, properties, sequences, GUID stability |
| [CLI Reference](CLI-Reference) | Every flag, every argument, exit codes, environment variables |
| [Architecture](Architecture) | Build pipeline, install-time pipeline, where state lives on disk |
| [Cookbook](Cookbook) | Six complete worked packages |
| [Coming From munkipkg](Coming-From-munkipkg) | Concept-by-concept mapping, and where the two tools genuinely differ |
| [Troubleshooting](Troubleshooting) | Symptom → cause → fix, with log locations |
| [Development](Development) | Repo layout, build, tests, release process |
| [FAQ](FAQ) | Questions a macOS admin asks in the first week |

## Related tools

- [cimian](https://github.com/windowsadmins/cimian) — the managed-software-update
  client that consumes these packages. Ships `cimipkg` in its toolset build.
- [pkg-inspector](https://github.com/windowsadmins/pkg-inspector) — inspects the
  contents of built `.msi` and `.nupkg` files.
- [sbin-installer](https://github.com/windowsadmins/sbin-installer) — installs
  `.nupkg` and `.pkg` payloads without the Chocolatey engine's hook limitations.
