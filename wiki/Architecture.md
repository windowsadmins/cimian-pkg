# Architecture

cimipkg is a single-assembly .NET console application. `Program` parses the
command line and hands off to `PackageBuilder`, which orchestrates one of three
format builders. Everything else is a service with one job.

## Components

| Type | Responsibility |
|---|---|
| `Program` | Command-line surface, logging setup, exit code |
| `PackageBuilder` | Orchestration: verify, clean, read manifest, load env, substitute, dispatch to a format builder, optionally wrap for Intune, optionally prompt for import |
| `MsiBuilder` | Builds the MSI database through its own `msi.dll` interop layer (`Services/Msi/`), plans and embeds cabinets, writes the script custom actions |
| `ChocolateyGenerator` | Generates `chocolateyInstall.ps1`, `chocolateyBeforeModify.ps1`, `chocolateyUninstall.ps1` and the `.nuspec` |
| `ScriptProcessor` | Placeholder substitution in scripts, hook discovery and ordering, script combination, safe PowerShell header injection |
| `PowerShellSyntax` | Pack-time parse validation of combined scripts using the real PowerShell parser |
| `CodeSigner` | signtool discovery and invocation, certificate store lookup, package signature block |
| `VersionParser` | Classifies and normalizes a version string per output format |
| `MsiVersionConverter` | Converts a version to the MSI three-field form |
| `UpgradeCodeGenerator` | UUIDv5 derivation of `UpgradeCode` and `ComponentId`; random `ProductCode` |
| `MsiPropertyReader` | Reads metadata back off a built MSI |
| `MsiReceiptManager` | Receipt read/write helper; nothing in cimipkg or Cimian currently calls it |
| `ImportPrompter` | The post-build `cimiimport` prompt, with its TTY check and timeout |
| `ZipArchiveHelper` | Zip archive support for the deprecated `.pkg` format |

`BuildInfo`, `ProductInfo`, `PackageSignature`, `MsiMetadata` and `MsiReceipt`
are the model types.

## Build pipeline

```mermaid
flowchart TD
    A[cimipkg my-package] --> B[Verify build-info.yaml exists]
    B --> C[Delete and recreate build/]
    C --> D[Deserialize build-info.yaml]
    D --> E{name and identifier<br/>non-empty?}
    E -->|no| X[Exit 1]
    E -->|yes| F[Load .env plus CIMIPKG_* env vars]
    F --> G[Expand placeholders in manifest fields]
    G --> H[Apply CLI signing overrides]
    H --> I[Detect payload files]
    I --> J[Parse and normalize version]
    J --> K{Output format}
    K -->|msi| L[MsiBuilder]
    K -->|nupkg| M[ChocolateyGenerator + nuget pack]
    K -->|pkg| N[ZipArchiveHelper]
    L --> O{--intunewin?}
    M --> O
    N --> O
    O -->|yes| P[IntuneWinAppUtil]
    O -->|no| Q[Post-build import prompt]
    P --> Q
    Q --> R[Exit 0]
```

Order matters in two places. The `.env` file is loaded **before** manifest
substitution, so a `${...}` in `signing_thumbprint` can resolve from it. CLI
signing overrides are applied **after** substitution, so they always win.

## MSI construction

```mermaid
flowchart TD
    A[Convert version to MSI three-field form] --> B[Generate ProductCode - random]
    B --> C[Resolve UpgradeCode - UUIDv5 of identifier, or explicit]
    C --> D[Parse supersedes GUIDs]
    D --> E[Create the MSI database and tables]
    E --> F[Write Property rows]
    F --> G[Write Directory table]
    G --> H[Write Upgrade table]
    H --> I{Payload files?}
    I -->|yes| J[Plan cabinet segments]
    J --> K[Write Media, Feature, Component, File rows]
    I -->|no| L[Write empty feature and registry marker]
    K --> M[Write install execute sequence]
    L --> M
    M --> N[Write launch conditions]
    N --> O{Scripts present?}
    O -->|yes| P[Combine, substitute, inject header, sign, validate, store in the Binary table]
    O -->|no| Q[Commit database]
    P --> Q
    Q --> R[Write summary information stream]
    R --> S[makecab per segment, embed each as a stream]
    S --> T[Sign the MSI]
```

The cabinet plan is computed once, inside the database scope, and consumed by
two separate passes — the table writer and the stream embedder. They must agree
on file-to-cabinet placement and sequence numbers, so they share the plan rather
than re-deriving it.

Streams are embedded after the database is committed, in a second open in
`Direct` mode, because a stream write is not part of the table transaction.

## Install-time pipeline

What happens on the endpoint when the MSI runs:

```mermaid
flowchart TD
    A[msiexec /i package.msi] --> B[AppSearch - probe CBS RebootPending]
    B --> C{REBOOTPENDING set?}
    C -->|yes| D[LaunchConditions aborts with a reboot message]
    C -->|no| E[FindRelatedProducts - populate PREVIOUSVERSIONSINSTALLED]
    E --> F[Costing]
    F --> G[CimianPreinstall - immediate]
    G --> H[InstallValidate]
    H --> I[InstallInitialize]
    I --> J[RemoveExistingProducts - retire older builds]
    J --> K[InstallFiles - extract CAB to INSTALLDIR]
    K --> L[RegisterProduct]
    L --> N[CimianPostinstall - deferred, LocalSystem]
    N --> O[InstallFinalize]
```

Before `CimianPreinstall`, three set-property actions pick the PowerShell
runtime, preferring `pwsh` 7 where installed. Each script custom action then
launches that runtime with a short bootstrap that does five things:

1. Export `CIMIAN_INSTALLDIR`, `CIMIAN_PHASE` and `CIMIAN_VERSION` into the
   process environment.
2. Read the base64 script from the MSI's `Binary` table through the
   `WindowsInstaller.Installer` COM object.
3. Write it to `%TEMP%\cimian-<Action>-<random>.ps1` and run it through
   `cmd.exe` with stdout and stderr redirected to a sidecar log.
4. Copy the log into the per-package log directory and delete the temp files.
5. Exit with the script's exit code.

## State on disk

### On the build host

| Path | Written by | Lifetime |
|---|---|---|
| `<project>\build\` | Every build | Deleted and recreated at the start of each build |
| `<project>\tools\` | `--nupkg` builds | Created and deleted within the build |
| `<project>\<identifier>.nuspec` | `--nupkg` builds | Deleted after `nuget pack` |
| `%TEMP%\cimipkg_cab_<guid>\` | MSI builds with payload | Deleted after cabinets are embedded |
| `%TEMP%\cimipkg-sign-<guid>.ps1` | Script signing | Deleted after the signature is read back |
| `%TEMP%\cimipkg-validate-<guid>.ps1` | Syntax validation | Deleted after validation |
| `%TEMP%\cimipkg_pkg_<guid>\`, `%TEMP%\cimipkg_resign_<guid>\` | `.pkg` builds | Deleted after the archive is written |
| `%TEMP%\intunewin_<guid>\` | `--intunewin` | Deleted after wrapping |

cimipkg writes nothing outside the project directory and `%TEMP%`. No registry
keys, no `%ProgramData%` state, no user configuration file.

### On the endpoint, after installing a cimipkg MSI

| Path | Contents |
|---|---|
| `<install_location>` | The payload tree, for copy-type packages |
| `%TEMP%\p_<guid>` | The staged payload, for installer-type packages |
| `%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\` | `preinstall.log`, `postinstall.log`, `uninstall.log` |
| `HKLM\SOFTWARE\Cimian\Packages` value `ScriptPackage` | The marker for payload-free packages — shared, not per-package |
| Standard MSI registration | Under the usual `Uninstall` and Installer hives, hidden from Programs and Features for installer-type packages |

## Design decisions worth knowing

**Direct `msi.dll`, not WiX.** MSI tables are written with SQL through cimipkg's
own interop layer (`Services/Msi/`). No `candle`, no `light`, no `.wxs`. That is
what makes "no WiX Toolset required" true.

**Exe custom actions, not VBScript or a managed CA DLL.** Each script action
launches `powershell.exe` or `pwsh.exe` directly, so nothing extra is needed on
the endpoint. Windows is removing VBScript, and an image without it fails every
VBScript action with error 2738.

**Scripts in the `Binary` table.** The command line carries only the short
bootstrap, so script size is not limited by command-line length.

**Synthetic file versions.** Stamping the package version onto unversioned
payload files is what makes the MSI authoritative for its payload. Without it,
Windows Installer's unversioned-file rule refuses to overwrite files it believes
were edited on disk.

**Pack-time script validation.** A script with a syntax error can never succeed
at install time; it fails on every device as an opaque 1603. Catching it at pack
time turns a fleet-wide outage into one failed build with a line number in the
CI log.
