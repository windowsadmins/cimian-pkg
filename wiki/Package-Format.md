# Package format

This page documents what cimipkg actually emits, at the level of MSI tables and
properties. Read it before writing tooling that consumes these packages, and
before changing `MsiBuilder`.

## Output artifacts

| Format | Flag | Container | Status |
|---|---|---|---|
| `.msi` | default | Windows Installer database with embedded CAB streams | Primary |
| `.nupkg` | `--nupkg` | NuGet package built by `nuget pack` | Supported, Chocolatey-compatible |
| `.intunewin` | `--intunewin` | Intune Win32 wrapper around either of the above | Supported |
| `.pkg` | `--pkg` | Zip archive with `payload/`, `scripts/`, `build-info.yaml` | Deprecated, marked for removal |

## The install model: stateless deployer

A cimipkg MSI is a **stateless deployer**, not a managed MSI product. The
contract is deliberately the same one `pkgbuild` plus `/usr/sbin/installer`
gives you on macOS:

> Every time the package is installed, it runs the preinstall script (if
> present), copies the payload to its destination (if present), and runs the
> postinstall script (if present). That's it. Consistently, every install.

To honour that on Windows, cimipkg sets what Windows genuinely needs and
deliberately avoids Windows Installer's stateful machinery.

**Scripts run on every install.** The preinstall and postinstall custom actions
are conditioned only on install-versus-uninstall (`NOT REMOVE="ALL"`), never on
component or version state. They fire on every `msiexec /i`, fresh or repeat.

**No `REINSTALL`, no repair.** cimipkg never forces `REINSTALL=ALL`. `REINSTALL`
is Windows Installer's *repair* path, and on any machine with SecureRepair
active — the default on modern Windows — the repair is validated against the
original install source. A managed client that installs from an ephemeral cache
will not have that source, so the repair aborts the whole install with 1603 (or
1625 outside an elevated context). **Do not reintroduce a
`SetReinstallAll`/`REINSTALL` custom action.**

**Payload is authoritative per version.** "Copies the payload" is realised as
"ensure the payload is present": files carry a synthetic `File.Version` (the
package version) so a new build always overwrites what is on disk, and
supersede gives every new version a fresh install. A byte-identical re-run of
the same version is a harmless no-op.

**No duplicate ARP clutter.** A deterministic `UpgradeCode` plus
`FindRelatedProducts` and `RemoveExistingProducts` means each install supersedes
any previously-installed build of the same product. This is the only
upgrade-table machinery cimipkg uses, and it exists solely to keep the
registration clean. It does not gate scripts or payload.

## MSI tables written

| Table | Contents |
|---|---|
| `Property` | Standard and Cimian-specific properties, plus user `msi_properties` |
| `Directory` | `TARGETDIR`, the known-folder or drive root, one row per install path segment, one row per payload subdirectory |
| `Component` | One per payload file (`Attributes=256`, 64-bit), or one registry marker component for a payload-free package |
| `File` | One per payload file, with a `Version` value always populated |
| `Media` | One row per cabinet |
| `Feature` | A single `DefaultFeature` rooted at `INSTALLDIR` |
| `FeatureComponents` | Every component mapped to `DefaultFeature` |
| `CustomAction` | With scripts, the three script actions and three runtime selectors; `SetInstallRoot` for a path outside the known folders |
| `Binary` | One row per script action, holding the base64 script |
| `InstallExecuteSequence` | The standard actions plus the script actions |
| `LaunchCondition`, `RegLocator` | The pending-reboot preflight |
| `AppSearch` | The pending-reboot probe, plus the `pwsh` lookup when there are scripts |
| `Signature`, `DrLocator` | With scripts, two rows each to locate `pwsh.exe` |
| `Upgrade` | One row for the primary `UpgradeCode`, plus one per `supersedes` entry |
| `Registry` | Only for payload-free packages, for the marker component |

The `Signature` table is created even when it has no rows. It must exist whenever
`AppSearch` is sequenced: some Windows Installer engines eagerly run the
file-locator probe while resolving `AppSearch` regardless of whether any row
references a file signature, and with the table absent that probe fails with
error 2228, `AppSearch` returns 3, and the install aborts with 1603 before
anything runs.

## Properties

### Standard

| Property | Value |
|---|---|
| `ProductName` | `product.name` |
| `ProductVersion` | The three-field converted version — see [Versioning](Versioning) |
| `ProductCode` | A fresh random GUID, **new on every build** |
| `UpgradeCode` | Deterministic UUIDv5 of `product.identifier`, or the explicit `upgrade_code` |
| `Manufacturer` | `product.developer`, or `Unknown` |
| `ProductLanguage` | `1033` |
| `ALLUSERS` | `1` |
| `ARPNOREPAIR` | `1` |
| `ARPNOMODIFY` | `1` |
| `ARPSYSTEMCOMPONENT` | `1`, only for installer-type packages (empty `install_location`) |
| `MSIFASTINSTALL` | `7` |
| `MsiLogging` | `voicewarmup` |
| `REBOOT` | `ReallySuppress` |
| `MSIRESTARTMANAGERCONTROL` | `Disable` |
| `REINSTALLMODE` | `amus` |
| `ARPCOMMENTS` | `product.description`, if set |
| `ARPURLINFOABOUT` | `product.url`, if set |
| `SecureCustomProperties` | `PREVIOUSVERSIONSINSTALLED`, unioned with any value you supply |

`REINSTALLMODE=amus` forces an aggressive overwrite on any repair or reinstall
operation that someone else initiates — reinstall all files regardless of
version, rewrite HKLM and HKCU entries, re-cache shortcuts. It does not cause
cimipkg to invoke repair itself.

### Cimian-specific

| Property | Value |
|---|---|
| `CIMIAN_PKG_IDENTIFIER` | `product.identifier` |
| `CIMIAN_PKG_FULL_VERSION` | The original, unconverted version string |
| `CIMIAN_PKG_BUILD_INFO` | The whole `build-info.yaml`, serialized after substitution, **base64-encoded** |
| `CIMIAN_PKG_SCRIPT_FORMAT` | `2`, on packages with scripts: they are carried in the `Binary` table |

`CIMIAN_PKG_BUILD_INFO` is the signal downstream readers use to recognize a
cimipkg-built MSI. It must stay present. It is base64-encoded so the value stays
single-line: a multi-line `Property` value confuses MSI's verbose property dump
and, far worse, once caused `PREVIOUSVERSIONSINSTALLED` to resolve to the YAML
blob at runtime, breaking every condition that referenced it.

To read it back:

```powershell
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$installer,@($msiPath,0))
$view = $db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@("SELECT Value FROM Property WHERE Property='CIMIAN_PKG_BUILD_INFO'"))
```

Simpler: use [pkg-inspector](https://github.com/windowsadmins/pkg-inspector).

## Summary information stream

| Field | Value |
|---|---|
| Title | `Installation Database` |
| Subject | `product.name` |
| Author | `product.developer`, or `Cimian` |
| Comments | `product.description`, or `<name> installer` |
| Template | `x64;1033`, or `Arm64;1033` |
| Revision number (package code) | A fresh GUID, **new on every build** |
| Creating application | `cimipkg` |
| Page count | `200` (x64) or `500` (arm64) — minimum installer version |
| Word count | `2` — compressed source files, CAB embedded |
| Security | `2` — read-only recommended |

Template is `x64;1033` (page count 200) by default, or `Arm64;1033` (page count
500) when `product.architecture` is `arm64` or `aarch64`. There is no 32-bit
output.

## Install execute sequence

| Sequence | Action | Condition |
|---|---|---|
| 50 | `AppSearch` | — |
| 100 | `LaunchConditions` | — |
| 200 | `FindRelatedProducts` | — |
| 790 | `SetInstallRoot` | only for a path outside the known folders |
| 800 | `CostInitialize` | — |
| 900 | `FileCost` | — |
| 1000 | `CostFinalize` | — |
| 1390 | `SetCimianPsExe` | with scripts |
| 1391 | `SetCimianPsExePreview` | `CIMIAN_PWSH7PREVIEW` |
| 1392 | `SetCimianPsExe7` | `CIMIAN_PWSH7` |
| 1398 | `CimianPreinstall` | `NOT (REMOVE="ALL")` |
| 1400 | `InstallValidate` | — |
| 1500 | `InstallInitialize` | — |
| 1525 | `RemoveExistingProducts` | — |
| 1600 | `ProcessComponents` | — |
| 1800 | `UnpublishFeatures` | — |
| 3500 | `RemoveFiles` | payload packages only |
| 4000 | `InstallFiles` | payload packages only |
| 6000 | `RegisterUser` | — |
| 6100 | `RegisterProduct` | — |
| 6300 | `PublishFeatures` | — |
| 6400 | `PublishProduct` | — |
| 6500 | `CimianPostinstall` | `NOT (REMOVE="ALL")` |
| 6510 | `CimianUninstall` | `REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE` |
| 6600 | `InstallFinalize` | — |

Several placements are load-bearing:

- `AppSearch` at 50 must precede `LaunchConditions` at 100, or the
  `REBOOTPENDING` property is empty when the condition evaluates it and the
  condition never fires.
- `CimianPreinstall` at 1398 precedes `InstallValidate` so a service holding a
  payload `.exe` open is stopped before the Files-In-Use check stalls for ~110
  seconds. The cost of being that early is that the action must be immediate,
  and therefore runs in the launching process's context.
- `RemoveExistingProducts` at 1525 runs early, right after `InstallInitialize`
  and before payload is laid down, minimizing the window where two copies of the
  same product overlap.
- `CimianPostinstall` and `CimianUninstall` are deferred, so they **must** sit
  between `InstallInitialize` and `InstallFinalize`. A deferred action scheduled
  after `InstallFinalize` is never written into the execute-sequence script and
  silently never runs.
- The `UPGRADINGPRODUCTCODE` guard on the uninstall action means replacing an old
  build does not run that build's uninstall script. Only an explicit removal does.

## Custom action types

| Action | Type | Meaning |
|---|---|---|
| `CimianPreinstall` | 50 | Run the exe named by the `CIMIAN_PSEXE` property, immediate |
| `CimianPostinstall` | 3122 | 50 + 1024 (deferred) + 2048 (no-impersonate) |
| `CimianUninstall` | 3186 | 3122 + 64 (continue) |
| `SetCimianPsExe`, `SetCimianPsExePreview`, `SetCimianPsExe7` | 51 | Set `CIMIAN_PSEXE` to Windows PowerShell 5.1, then to `pwsh` 7-preview or 7 if found |
| `SetInstallRoot` | 51 | Set the drive root for a path outside the known folders |

Only the uninstall action carries `+64` (`msidbCustomActionTypeContinue`). A
failing preinstall or postinstall script fails the action and, because
postinstall runs before `InstallFinalize`, the install rolls back cleanly.

Deferred + no-impersonate is what lets postinstall run as `LocalSystem`
regardless of how the MSI was launched. An immediate postinstall ran in the
launching user's token, so a non-elevated attended double-click could not write
HKLM and failed with 1720 — orphaning attended-provisioned devices.

A deferred exe action's command line is formatted when the execution script is
generated, so `[INSTALLDIR]`, `[OriginalDatabase]` and `[CIMIAN_PSEXE]` reach it
without a `CustomActionData` companion.

## Launch conditions

One condition is written unless `CIMIAN_PKG_DISABLE_LAUNCH_CONDITIONS=1` was set
at build time:

| Element | Value |
|---|---|
| `RegLocator` | HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`, Name NULL, Type 2 |
| `AppSearch` | `REBOOTPENDING` ← that signature |
| `LaunchCondition` | `Installed OR NOT REBOOTPENDING` |

With `Name` NULL, the search resolves to the *existence of the key itself*,
which is what "pending reboot" means for that key. The failure message is:

```text
A pending Windows reboot must be completed before this Cimian package can be
installed. Please reboot the computer and run the installer again.
```

## Upgrade table

One row per upgrade family:

| Column | Value |
|---|---|
| `UpgradeCode` | The primary code, or a `supersedes` entry |
| `VersionMin` | `0.0.0` |
| `VersionMax` | empty |
| `Language` | empty |
| `Attributes` | `260` — 4 (`IgnoreRemoveFailure`) + 256 (`LanguagesExclusive`) |
| `ActionProperty` | `PREVIOUSVERSIONSINSTALLED` |

`VersionMin='0.0.0'` (exclusive) with an empty `VersionMax` matches every real
version. This is deliberately **not** a version-gated upgrade: the most recent
install always wins regardless of the version it carries, which matters because
two builds stamped in the same hour can share an MSI `ProductVersion`.

The `IgnoreRemoveFailure` bit is load-bearing. If an old product's cached
package is missing or corrupt, its removal is skipped and the new install still
completes with exit 0 — never a silent `/qn` source-prompt abort.

`supersedes` rows share the same `ActionProperty`, so `RemoveExistingProducts`
uninstalls anything found in any listed family. That is the only way to retire a
product whose derived `UpgradeCode` moved because `product.identifier` changed:
once the code changes, the new build stops superseding the old one and both sit
in Add/Remove Programs sharing a keypath. Duplicates and the primary code are
skipped so the composite primary key cannot collide.

## Determinism and per-build identifiers

cimipkg MSIs are **not** byte-reproducible. Know which identifiers are stable
and which are not, because consumers must never pin an unstable one.

| Identifier | Stability | Derivation |
|---|---|---|
| `UpgradeCode` | **Stable** across every build of the same `product.identifier` | UUIDv5 (SHA-1, RFC 4122) over a fixed namespace GUID and the identifier |
| `ComponentId` | **Stable** for the same identifier and relative payload path | UUIDv5 over `<identifier>:<relative/path>` |
| File and component keys | Stable — derived from the sanitized relative path, or from the component id when the 72-character MSI identifier limit is exceeded | — |
| `ProductCode` | **Changes on every build** | `Guid.NewGuid()` |
| Package code (summary info revision number) | **Changes on every build** | `Guid.NewGuid()` |
| Installer-type staging directory `p_<guid>` | **Changes on every build** | `Guid.NewGuid()` |
| The marker component id for payload-free packages | **Changes on every build** | `Guid.NewGuid()` |

**Never pin a `ProductCode` in a detection rule, a pkginfo, an Intune detection
method, or an uninstall script.** A rebuild of the same source produces a
different one. Detect on `UpgradeCode`, on `CIMIAN_PKG_IDENTIFIER`, or on the
presence and version of an installed file.

Other sources of build-to-build variation, even with identical inputs:

- `${TIMESTAMP}` / `${DATE}` / `${DATETIME}` resolve to the build host's local
  clock.
- Authenticode signatures embed a countersigned timestamp.
- CAB construction is not guaranteed byte-stable across `makecab` versions.

## Payload-free packages

A project with no payload files still needs something for Windows Installer to
install, or the sequence is short-circuited. cimipkg writes:

- A `Media` row with `LastSequence` 0 and no cabinet.
- A `Registry` table and a marker component `C_CimianMarker` with
  `Attributes=260`, keyed on a registry value.
- `HKLM\SOFTWARE\Cimian\Packages`, value name `ScriptPackage`, data `1`.

That registry value is a shared marker across all script-only cimipkg packages —
it is not per-package state and must not be used to detect a specific product.

## Cabinets

| Property | Value |
|---|---|
| Compression | MSZIP |
| Segment size | ~1.5 GB of uncompressed input per cabinet |
| Single-segment name | `product.cab` |
| Multi-segment names | `product1.cab`, `product2.cab`, … |
| Embedding | As MSI streams, referenced with a `#` prefix in `Media.Cabinet` |
| Name inside the cab | The `File` table key, e.g. `F_bin_app_exe` |

Files are never split across cabinets — chunking happens at the file-group
level, so `makecab` runs with `MaxDiskSize=0` per cabinet.

## Short filenames

Every `File.FileName` is written as `SHORT~N.EXT|LongName`. The short name is the
first six alphanumeric characters of the base name, uppercased, plus `~` and the
file's sequence number, plus up to three alphanumeric extension characters. The
sequence number guarantees uniqueness.

## nupkg layout

```text
<identifier>.<version>.nupkg
└── tools/
    ├── payload/                     if the project has payload files
    ├── chocolateyBeforeModify.ps1   from preinstall*.ps1, if any exist
    ├── chocolateyInstall.ps1        payload copy or vendor install, then postinstall*.ps1
    └── chocolateyUninstall.ps1      vendor uninstall and/or uninstall.ps1
```

The nuspec `<id>` is `product.identifier` and `<version>` is the normalized
version. The file is renamed to `<product.name>-<version>.nupkg` after
`nuget pack`, and the generated `.nuspec` is deleted from the project directory.

The temporary `tools/` directory is created inside the project directory during
the build and removed afterwards.

## intunewin

| Input | Setup file passed to `IntuneWinAppUtil` |
|---|---|
| `.msi` | The MSI itself — Intune installs MSIs natively |
| `.nupkg` | A generated `Install.ps1` wrapper that bootstraps Chocolatey if needed, renames the package to the id-and-version form Chocolatey expects, and runs `choco install` or `choco upgrade` |

The output is renamed to match the package stem and lands next to the package in
`build/`.
