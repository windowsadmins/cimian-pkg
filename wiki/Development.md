# Development

## Repository layout

```text
cimian-pkg/
├── Cimian.CLI.cimipkg.csproj      the CLI project
├── Directory.Build.props          shared build properties and package references
├── Program.cs                     command line, logging, exit code
├── Models/
│   ├── BuildInfo.cs               build-info.yaml model, placeholder expansion, DynamicVersion
│   ├── MsiMetadata.cs             metadata read from or written to an MSI Property table
│   └── MsiReceipt.cs              the %ProgramData% install receipt model
├── Services/
│   ├── PackageBuilder.cs          orchestration, .env loading, pkg and nupkg builds, intunewin
│   ├── MsiBuilder.cs              the MSI database, cabinets, custom actions
│   ├── ChocolateyGenerator.cs     chocolatey scripts and .nuspec
│   ├── ScriptProcessor.cs         placeholder substitution, hook discovery, header injection
│   ├── PowerShellSyntax.cs        pack-time parse validation
│   ├── CodeSigner.cs              signtool discovery and invocation
│   ├── VersionParser.cs           version classification and normalization
│   ├── MsiVersionConverter.cs     three-field MSI version conversion
│   ├── UpgradeCodeGenerator.cs    UUIDv5 GUID derivation
│   ├── MsiPropertyReader.cs       reads metadata back off a built MSI
│   ├── MsiReceiptManager.cs       receipt read/write/list
│   ├── ImportPrompter.cs          the post-build cimiimport prompt
│   ├── ZipArchiveHelper.cs        zip support for the deprecated .pkg format
│   ├── ProcessRunner.cs           runs external tools with a timeout
│   └── Msi/                       interop layer over msi.dll
├── tests/
│   ├── Cimian.Cimipkg.Tests.csproj
│   ├── *.cs                       xunit test classes
│   └── Integration/               Windows Sandbox install harness
├── .github/workflows/
│   ├── ci.yml                     build and test on PR and push to main
│   └── release.yml                tag-triggered release build
└── LICENSE                        MIT License
```

## Prerequisites

| Requirement | Notes |
|---|---|
| .NET 10 SDK | CI uses `dotnet-quality: preview`. `LangVersion` is `preview` |
| Windows | The target framework is `net10.0-windows` and much of the code is Windows-specific |
| Windows SDK signing tools | Only needed to exercise signing paths |

## Build

```powershell
dotnet build Cimian.CLI.cimipkg.csproj -c Release
```

Publish a single-file self-contained binary the way the release workflow does:

```powershell
dotnet publish Cimian.CLI.cimipkg.csproj -c Release -r win-x64 --self-contained -o publish -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true
```

For arm64, swap `-r win-arm64`.

Key properties from `Directory.Build.props`:

| Property | Value |
|---|---|
| `TargetFramework` | `net10.0-windows` |
| `RuntimeIdentifiers` | `win-x64;win-arm64` |
| `PublishSingleFile`, `SelfContained` | `true` |
| `PublishTrimmed` / `TrimMode` | `true` / `partial` |
| `Nullable`, `ImplicitUsings` | `enable` |
| `Deterministic` | `true` |
| `TreatWarningsAsErrors` | `false`, `WarningLevel` 5 |

Assembly version, file version and product version default to
`yyyy.MM.dd.HHmm` evaluated at build time, so a local build is stamped with the
build minute. The release workflow overrides all of them with the tag version.

Package references: `System.CommandLine` in the project file; `Microsoft.Extensions.Logging`,
`Microsoft.Extensions.Logging.Console` and `YamlDotNet` in
`Directory.Build.props`, applied only for standalone builds so the project can
also be consumed as part of a larger toolset build.

`InternalsVisibleTo` exposes internals to `Cimian.Cimipkg.Tests`, which is why
several methods are `internal` rather than private.

## Tests

```powershell
dotnet test tests/Cimian.Cimipkg.Tests.csproj -c Release
```

xunit with Moq for the logger dependencies. The suite covers:

| File | Area |
|---|---|
| `BuildInfoTests.cs` | Manifest deserialization and placeholder expansion |
| `ScriptProcessorTests.cs` | Placeholder patterns, header injection, hook discovery and ordering |
| `MsiBuilderTests.cs` | Table writing, cabinet planning, custom action command line generation |
| `SupersedeMachineryTests.cs` | The Upgrade table and supersede rows |
| `VersionParserTests.cs` | Version classification and normalization |
| `PackageBuilderEnvTests.cs` | `.env` and `CIMIPKG_` resolution precedence |
| `PowerShellSyntaxTests.cs` | Pack-time parse validation |
| `PeMachineRunnableOnTests.cs` | PE machine-type validation for signtool discovery |
| `ImportPrompterTests.cs` | The yes/no prompt and its timeout |
| `ZipArchiveHelperTests.cs` | Zip creation, extraction and content hashing |
| `InstallLocationTests.cs` | `install_location` resolution and the Directory table |
| `MsiDatabaseTests.cs` | The `msi.dll` interop layer |
| `SelfUpdateLockReleaseTests.cs` | The injected lock-release preamble |

`BuildScriptActionCommandLine` is deliberately public so tests can assert on the
generated command line without creating an MSI database.

`tests/Integration/` holds a Windows Sandbox harness that installs, repairs,
upgrades and uninstalls probe packages on an image without VBScript. Its
`README.md` has the commands.

## CI

`.github/workflows/ci.yml` runs on pull requests to `main` and pushes to `main`.

| Setting | Value |
|---|---|
| Runner | `windows-latest`, 30-minute timeout |
| Concurrency | Grouped by ref with `cancel-in-progress: true` |
| .NET | `10.0.x`, preview quality |
| `TZ` | `America/Vancouver` |
| Permissions | `contents: read` |

Steps: checkout, setup .NET, restore the NuGet cache keyed on project and props
file hashes, restore both projects, build the CLI in Release, run the tests with
a `.trx` logger, upload the results as an artifact (always, even on failure).

`TZ` is pinned because `${TIMESTAMP}`, `${DATE}` and `${DATETIME}` all resolve
from the build host's local clock.

## Release process

`.github/workflows/release.yml` triggers on tags matching `v*` and needs
`contents: write`.

**Build job.** Matrix over `win-x64` and `win-arm64`, `fail-fast: false`, on
`windows-latest`.

1. Derive the version by stripping the leading `v` from the tag name.
2. Restore.
3. `dotnet publish` self-contained single-file with compression, passing the
   derived version as `Version`, `AssemblyVersion`, `FileVersion` and
   `InformationalVersion`.
4. Verify `publish/cimipkg.exe` exists — a missing binary throws rather than
   producing an empty artifact.
5. Compress it to `staging/cimipkg-<arch>.zip` and upload with 14-day retention.

**Release job.** Runs on `ubuntu-latest` after both builds, downloads both
artifacts merged into one directory, and creates the GitHub release with
`gh release create`, marked `--latest`, attaching both zips.

The release notes are generated from the GitHub API's `generate-notes` endpoint
and then post-processed: ` by @user in ` is rewritten to ` in `, and the
"New Contributors" section and its lines are stripped. A build-info preamble is
prepended recording the .NET SDK version, the runner OS, a link to the workflow
run, the source commit, and a note that the artifacts are unsigned, followed by
PowerShell instructions for signing them.

To cut a release:

```powershell
git tag v2.1.0
```

```powershell
git push origin v2.1.0
```

Artifacts published by this workflow are **unsigned**. Signing for enterprise
distribution is a separate, downstream step.

## Coding conventions

- Nullable reference types are enabled. Honour the annotations.
- Comments in this codebase explain *why*, usually anchored to a specific field
  incident. Several of them are load-bearing warnings — the `REINSTALL` note in
  `MsiBuilder`, the bare-`$` note in `ScriptProcessor`, the empty `Signature`
  table note. Do not delete them, and do not undo what they describe.
- Services take an `ILogger<T>` and are constructed in `Program`. Keep them
  testable with mocked loggers.
- MSI table writes go through `db.Execute` with `EscSql` applied to every
  interpolated value.
- New MSI identifiers must respect the 72-character limit, with a GUID fallback.

### The one rule for MsiBuilder

An install must always perform three steps — preinstall, payload, postinstall —
and never invoke the maintenance or repair engine. Any change must move *toward*
"just runs the three steps every time," never toward Windows Installer's
stateful upgrade and repair behaviour.

Concretely: do not add a `SetReinstallAll` or `REINSTALL` custom action, do not
gate the script actions on component or version state, and do not version-gate
the `Upgrade` table row.

## Deprecated surface

The `.pkg` format is marked for removal, flagged throughout the source as
`TODO(pkg-sunset)`. That covers the `--pkg` flag, `--resign` and its two
certificate flags, `PackageBuilder.BuildPkgPackage`,
`PackageBuilder.ResignPackage`, and the whole `ZipArchiveHelper` class. Do not
build new functionality on it.
