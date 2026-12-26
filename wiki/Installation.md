# Installation

`cimipkg` is a single self-contained executable. It has no installer of its
own — you drop `cimipkg.exe` somewhere on `PATH` and run it.

## Supported platforms

| Property | Value |
|---|---|
| OS | Windows (the build targets `net10.0-windows`) |
| Architectures | `win-x64`, `win-arm64` |
| .NET runtime | None required — releases are published self-contained and single-file |
| Elevation | Not required to *build* a package. Elevation is only needed to *install* one |

The published binaries are self-contained (`SelfContained=true`,
`PublishSingleFile=true`, `PublishTrimmed=true` with `TrimMode=partial`), so no
.NET SDK or runtime has to be present on the build host.

### Build-host prerequisites

cimipkg shells out to a small number of tools that ship with Windows or with the
Windows SDK. Which ones you need depends on what you are building.

| Tool | Needed for | Where it comes from | If missing |
|---|---|---|---|
| `makecab.exe` | Any MSI with a non-empty `payload/` | In-box on every Windows install (`%SystemRoot%\System32`) | Build fails with the makecab exit code and stderr |
| `powershell.exe` (5.1) or `pwsh` | Pack-time PowerShell syntax validation of embedded scripts | In-box (5.1); `pwsh` if on `PATH` | Validation is skipped with a logged note; the build continues |
| `signtool.exe` | Code signing (MSI and embedded scripts) | Windows 10/11 SDK "Signing Tools for Desktop Apps" | Signing throws `FileNotFoundException` and the build fails |
| `nuget.exe` | `--nupkg` builds only | [nuget.org downloads](https://www.nuget.org/downloads) | Build fails: "NuGet is not installed or not in PATH" |
| `IntuneWinAppUtil.exe` | `--intunewin` only | Microsoft Win32 Content Prep Tool | Warning logged, `.intunewin` step skipped, build still succeeds |

MSI construction itself needs nothing else — the Windows Installer database is
written through cimipkg's own interop layer over `msi.dll` (`Services/Msi/`). There is no WiX compiler dependency and `msiexec` is never invoked
at build time.

## Install methods

### Pre-built binaries (recommended)

Releases publish one zip per architecture, containing a single `cimipkg.exe`.

```powershell
Invoke-WebRequest -Uri "https://github.com/windowsadmins/cimian-pkg/releases/latest/download/cimipkg-win-x64.zip" -OutFile "$env:TEMP\cimipkg.zip"
```

```powershell
Expand-Archive -Path "$env:TEMP\cimipkg.zip" -DestinationPath "C:\Program Files\Cimian" -Force
```

Add that directory to the machine `PATH`:

```powershell
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';C:\Program Files\Cimian', 'Machine')
```

For arm64 hosts, substitute `cimipkg-win-arm64.zip`.

### As part of the Cimian toolset

`cimipkg` ships inside the [Cimian](https://github.com/windowsadmins/cimian)
tools build alongside `cimiimport`. If you already deploy Cimian to your build
or admin workstations, `cimipkg.exe` is already present and on `PATH`, and the
post-build import prompt will find `cimiimport.exe` sitting next to it.

### Build from source

Requires the .NET 10 SDK (the CI pipeline uses `dotnet-quality: preview`).

```powershell
git clone https://github.com/windowsadmins/cimian-pkg.git
```

```powershell
dotnet publish Cimian.CLI.cimipkg.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o publish
```

For arm64, swap `-r win-arm64`. The output is `publish\cimipkg.exe`.

## Releases are unsigned

GitHub release artifacts are built by a public GitHub Actions workflow and are
published **unsigned**. If your environment requires signed binaries, sign them
yourself with your organization's code-signing certificate before distribution:

```powershell
$cert = "Your Certificate Name"
$timestampUrl = "http://timestamp.digicert.com"
Get-ChildItem -Recurse -Include *.exe | ForEach-Object {
    signtool sign /fd SHA256 /tr $timestampUrl /td SHA256 /n $cert $_.FullName
}
```

## Verify the install

```powershell
cimipkg --help
```

You should get the root command's help listing `--pkg`, `--nupkg`,
`--intunewin`, `--env`, `--create`, and the signing flags. A quick end-to-end
smoke test:

```powershell
cimipkg --create "$env:TEMP\cimipkg-smoke"
```

```powershell
cimipkg --verbose "$env:TEMP\cimipkg-smoke"
```

That scaffold has no payload and no scripts, so it produces a scripts-only MSI
in `$env:TEMP\cimipkg-smoke\build\`. Exit code 0 means the toolchain works.

## Uninstall

Delete `cimipkg.exe` and remove its directory from `PATH`. cimipkg writes no
registry keys, no `%ProgramData%` state and no configuration of its own — the
only files it creates are inside the project directory you point it at (`build/`
and, transiently during a `--nupkg` build, `tools/`).

Packages that cimipkg *built* are a separate matter: those are ordinary MSIs and
are removed with `msiexec /x` or from Programs and Features. See
[Package Format](Package-Format) for what an installed cimipkg MSI leaves behind.
