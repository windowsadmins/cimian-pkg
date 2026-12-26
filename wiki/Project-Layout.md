# Project layout

A cimipkg project is a directory. Everything cimipkg needs is in it, and
nothing outside it is consulted except the process environment and the tools
listed in [Installation](Installation).

```text
my-package/
├── build-info.yaml      required
├── .env                 optional, gitignored
├── payload/             optional
├── scripts/             optional
└── build/               generated
```

## What each entry means

| Entry | Required | Purpose |
|---|---|---|
| `build-info.yaml` | Yes | The manifest. Its absence is a hard error: `build-info.yaml not found in project directory.` |
| `payload/` | No | Files to install. The directory tree under it is reproduced verbatim at the destination |
| `scripts/` | No | PowerShell hooks. Only `*.ps1` at the top level are picked up |
| `.env` | No | `KEY=value` lines used for `${NAME}` substitution and auto-detected in the project root |
| `build/` | Generated | Output directory. **Deleted and recreated at the start of every build** |
| `tools/` | Generated | Created and deleted again during a `--nupkg` build only. Do not put anything there |

Only `build-info.yaml` is checked for existence up front. `product.name` and
`product.identifier` must be non-empty or the build fails immediately.

Unlike munkipkg, there is no `build-info.plist` and no `build-info.json` —
`build-info.yaml` is the only manifest filename and the only format read.

## Scaffolding a project

```powershell
cimipkg --create my-package
```

That creates `my-package/`, `my-package/payload/`, `my-package/scripts/`, a
starter `build-info.yaml`, and a commented `.env`. The generated manifest is:

```yaml
product:
  name: NuPkgProjectName
  version: 1.0.0
  developer: ACME Corp
  identifier: com.company.projectname
postinstall_action: none
signing_certificate:
install_location: C:\
```

Change `name`, `identifier` and `install_location` before your first build.

## Payload staging

The `payload/` directory has no magic subdirectories. Whatever tree you put
under it is the tree that appears at the destination:

```text
payload/
  Config/
    settings.json
  app.exe
```

installs as

```text
<install_location>\Config\settings.json
<install_location>\app.exe
```

Each file becomes its own MSI `Component` with its own `File` row; each
intermediate directory becomes its own `Directory` row. Directory nesting is
preserved properly — files with the same basename under different parents do not
collide.

An **empty** `payload/` directory is treated as no payload at all. The check is
recursive: a payload directory containing only empty subdirectories counts as
empty, and empty directories are therefore never created at the destination.

### The install_location contract

`install_location` is where the payload goes. Any absolute drive path is
honoured.

| `install_location` | Result |
|---|---|
| Under `%ProgramFiles%` | Mapped to the MSI `ProgramFiles64Folder` known folder plus the remaining path segments |
| Under `%ProgramFiles(x86)%` | Mapped to `ProgramFilesFolder` plus the remaining path segments |
| Under `%ProgramData%` | Mapped to `CommonAppDataFolder` plus the remaining path segments |
| Any other absolute path | Rooted on its own drive: `C:\Tools\Acme` installs to `C:\Tools\Acme` |
| Relative, or containing `.` or `..` segments | The build fails with `install_location '<value>' is not an absolute path` |
| Omitted / empty, with a payload | Installer-type. Payload is staged to a temp directory and it is your scripts' job to deploy it |

A user profile is per-user and cannot be named as one `install_location`. Stage
the files and fan them out from a `postinstall.ps1` using `$payloadRoot`; the
[Cookbook](Cookbook) has a worked example.

An `install_location` that is *exactly* a known-folder root (`C:\Program Files`,
`C:\ProgramData`) is handled: `INSTALLDIR` is created pointing at the root
itself, so the payload lands directly in it.

### Installer-type packages (empty install_location)

When `install_location` is absent or blank, the MSI treats the package as
**installer-type**:

- `INSTALLDIR` resolves at install time to `%TEMP%\p_<guid>` under MSI's
  `TempFolder`, which for an elevated install is the SYSTEM temp directory.
- The payload is laid down there.
- `ARPSYSTEMCOMPONENT=1` is set on the wrapper, so it does not appear in
  Programs and Features. This is deliberate: an installer-type package usually
  wraps a vendor MSI/EXE that registers its own ARP entry, and two rows for the
  same software is worse than none.
- Your scripts read `$payloadRoot` (equivalently `$env:CIMIAN_INSTALLDIR`) to
  find the staged files.

This is the direct analogue of a payload-free macOS package whose postinstall
does the real work from `$1`/`$3`, and of sbin-installer extracting a `.pkg` to
`%TEMP%\p_<guid>`.

Note the two independent notions of "installer package" in the source, because
they do not always agree:

- `product.installer_type` being set (or a project having no payload files at
  all) makes the package installer-type for `--nupkg` script generation.
- An empty `install_location` is what makes the **MSI** installer-type.

For MSI builds, `install_location` alone decides. Setting `installer_type: msi`
while also setting `install_location` gives you a normal copy-type MSI.

### Large payloads

Payload is packed into CAB archives embedded as MSI streams. cimipkg plans the
cabinet layout itself:

- Files are grouped in order into segments of roughly 1.5 GB of uncompressed
  input each.
- A single-segment payload produces one cabinet named `product.cab`.
- Multi-segment payloads produce `product1.cab`, `product2.cab`, … with one
  `Media` row per cabinet, the standard MSI multi-disk pattern.
- A single source file larger than the threshold is not rejected — it gets its
  own oversize cabinet, and `makecab` will fail informatively if the CAB format's
  hard limit is exceeded.

You do not configure this. It is derived from the payload.

## The scripts directory

Only `*.ps1` files directly in `scripts/` are collected — the search is
top-directory only, so subdirectories of `scripts/` are ignored for hook
discovery. See [Scripts](Scripts) for the naming rules, ordering and runtime
contract.

For MSI builds, the presence of *any* `.ps1` in `scripts/` is what causes the
three script custom actions to be written. A `scripts/` directory containing
only `.cmd` or `.bat` files produces an MSI with no script actions at all.

## The build directory

`build/` is removed with its contents and recreated at the very start of every
build, before the manifest is even read. Never keep anything there. The built
package is the only thing you should expect to find in it afterwards
(plus a `.intunewin` when `--intunewin` was used).
