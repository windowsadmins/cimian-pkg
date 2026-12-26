# FAQ

### Is this munkipkg for Windows?

That is the design intent. Same project-directory-as-source-of-truth model, same
one-command build, and deliberately the same install semantics `pkgbuild` plus
`/usr/sbin/installer` give you: preinstall, payload, postinstall, every install,
consistently. The differences that matter are catalogued in
[Coming From munkipkg](Coming-From-munkipkg).

### Do I need the WiX Toolset?

No. cimipkg writes MSI tables directly through its own interop layer over
`msi.dll` (`Services/Msi/`).
There is no `candle`, no `light`, no `.wxs` file, and `msiexec` is never invoked
at build time. The only external tools it shells out to are `makecab` (in-box),
`signtool` (SDK, only if signing), `nuget` (only for `--nupkg`) and
`IntuneWinAppUtil` (only for `--intunewin`).

### Can I write `build-info.plist` or `build-info.json` instead?

No. `build-info.yaml` is the only filename checked and YAML is the only format
parsed.

### How do I install files into user profiles?

Not through `install_location` — user profiles are per-user and cannot be named
as one destination. Stage the
files machine-wide (or leave `install_location` empty) and fan them out from a
postinstall. There is a complete worked example in the [Cookbook](Cookbook).

Two caveats: the script runs as `LocalSystem` with no user hive loaded, so
`HKCU` is not the installing user's hive; and only profiles that exist at
install time are covered unless you also seed `C:\Users\Default`.

### Can I pin the ProductCode for detection?

No. The `ProductCode` is a fresh random GUID on every single build, as is the
MSI package code. Pin the `UpgradeCode` instead — it is a UUIDv5 derived from
`product.identifier` and is stable across every build of that product — or
detect on `CIMIAN_PKG_IDENTIFIER`, or on an installed file's presence and
version.

### Are builds reproducible?

Not byte-for-byte. `ProductCode`, the package code, and (for installer-type
packages) the staging directory name are regenerated per build. `${TIMESTAMP}`
resolves from the build host's local clock. Authenticode signatures embed a
timestamp. What *is* stable: `UpgradeCode`, every `ComponentId`, and the file and
component keys. See [Package Format](Package-Format).

### Why does my MSI report version `26.9.314` when I set `2026.09.03.1417`?

Windows Installer's `ProductVersion` has three fields capped at 255/255/65535, so
a date-time version has to be compressed — and the minute is
dropped. The original string survives in the filename and in the
`CIMIAN_PKG_FULL_VERSION` property. Read that one. Details in
[Versioning](Versioning).

Note the consequence: two builds in the same hour can share an MSI
`ProductVersion`. That is exactly why cimipkg's `Upgrade` row is not
version-gated — the most recent install always wins.

### My scripts did not run at all. Why?

The most common cause is that they are not `.ps1` files directly in `scripts/`.
Hook discovery is top-directory only and `.ps1` only. A `scripts/` directory of
`.cmd` files produces an MSI with no script custom actions whatsoever.

Second most common: the filename does not match `preinstall*.ps1`,
`postinstall*.ps1` or `uninstall*.ps1`.

### PowerShell 5.1 or 7?

The runtime is resolved on the endpoint at install time: PowerShell 7 if it is
installed at `%ProgramW6432%\PowerShell\7\pwsh.exe` (or the `7-preview` path),
otherwise Windows PowerShell 5.1. There is no `PATH` lookup, so a `pwsh`
installed somewhere non-standard is not found.

Write 5.1-compatible scripts. `#Requires -Version 7` is honoured where pwsh is
present, but the package will still fail on machines without it.

### What happens if my script exits non-zero?

For preinstall and postinstall: the custom action fails and the install fails —
surfaced as 1603 or 1720. Because the deferred postinstall runs before
`InstallFinalize`, the install rolls back cleanly. This is deliberate, so a
managing client records a real failure rather than a phantom success that
install checks then contradict forever.

For uninstall: ignored. A broken uninstall script cannot wedge a removal.

End scripts you do not want to fail with an explicit `exit 0`, and wrap optional
work in `try`/`catch` — PowerShell's exit code otherwise reflects the last
native command.

### Where do I find my script's output?

In the sidecar log,
`%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\postinstall.log` (and
the preinstall and uninstall equivalents). Script output is not written to the
msiexec log, which shows only the action and its return code.

### What is `$payloadRoot`?

The directory the payload was laid into. `$payloadDir` and `$installLocation`
are aliases of the same value. For a copy-type package it is the resolved
install directory, hardcoded at build time; for an installer-type package it is
resolved at install time from `$env:CIMIAN_INSTALLDIR`.

Use it for every path in your script — the working directory is not set for
script custom actions, so relative paths do not work.

### Can I use `$MY_VAR` instead of `${MY_VAR}` in a script?

No, and this is not an oversight. Bare-`$` substitution is indistinguishable
from an ordinary PowerShell variable, and combined with environment fallback it
once rewrote things like `$Path` with build-agent values at pack time and
corrupted every embedded script into an install-time 1603. Only `${NAME}` is
substituted, and only where the name starts with a letter or underscore and
contains letters, digits and underscores.

### What happens if a `${VAR}` does not resolve?

**Nothing visible.** The literal `${VAR}` text is left in place and the build
succeeds. There is no strict mode and no flag to make it fatal.

That is genuinely dangerous for credentials: `${API_KEY}` is itself valid
PowerShell, so the shipped script parses fine, the variable is `$null`, and every
endpoint authenticates with an empty value while the package reports a clean
install. Gate it in your pipeline — [Variable Substitution](Variable-Substitution)
has a snippet.

### Why isn't my environment variable being substituted into a script?

Script substitution only sees the `.env` file and process environment variables
prefixed `CIMIPKG_`. The prefix is retained in the key, so `CIMIPKG_API_KEY`
resolves `${CIMIPKG_API_KEY}`, not `${API_KEY}`.

The namespacing mirrors munkipkg's `MUNKIPKG_` convention and exists so that
arbitrary CI environment variables — tokens, credentials, `PATH` — cannot leak
into shipped scripts.

Manifest fields are different: they *do* fall back to the whole process
environment. So the same placeholder can resolve in `build-info.yaml` and not in
a script.

### Are `${TIMESTAMP}` and `${DATE}` available in scripts?

No. The built-in tokens (`TIMESTAMP`, `DATE`, `DATETIME`, `version`) are
manifest-only. In a script, use `$env:CIMIAN_VERSION` or compute what you need at
runtime.

### Why doesn't my package appear in Programs and Features?

Because `install_location` is empty, which makes it an installer-type package
and sets `ARPSYSTEMCOMPONENT=1`. Such a package normally wraps a vendor
installer that registers its own entry, and two rows for the same software is
worse than one. It is still installed and still visible to MSI tooling reading
the registry.

### Why do I have a dozen Add/Remove Programs entries for one product?

The `UpgradeCode` changed between builds, so newer builds stopped superseding
older ones. It is derived from `product.identifier`, so renaming the identifier
moves it. Add the old family's code to `supersedes` to clean them up on the next
install.

### The install failed with a reboot message. Can I turn that off?

Every cimipkg MSI carries a launch condition that aborts when
`HKLM\...\Component Based Servicing\RebootPending` exists, so a machine mid-servicing
fails fast instead of ending up half-configured. Reboot the machine, or rebuild
the package with `CIMIAN_PKG_DISABLE_LAUNCH_CONDITIONS=1` set on the build host.

### Why is the install hanging for two minutes before doing anything?

A payload `.exe` is held open by a running service, and `InstallValidate` is
sitting through a Files-In-Use timeout it can never satisfy. When `scripts/`
holds at least one `.ps1`, cimipkg auto-injects a lock-release preamble for
payload `.exe` files that stops matching
scheduled tasks and kills instances under `%ProgramFiles%` — but a service, or a
binary outside `%ProgramFiles%`, needs an explicit `Stop-Service` in a
`preinstall.ps1`.

### I reinstalled the same version and nothing changed. Is that a bug?

No. A byte-identical re-run of the same version is a maintenance no-op — the
files are already there, nothing changed, and cimipkg deliberately never invokes
the repair engine to force a redundant copy. Bump the version; `${TIMESTAMP}`
makes that automatic.

### Why doesn't cimipkg use `REINSTALL=ALL` to force a re-copy?

Because `REINSTALL` is Windows Installer's *repair* path. On any machine with
SecureRepair active — the default on modern Windows — the repair is validated
against the original install source. A managed client that installs from an
ephemeral cache does not have that source, so the repair aborts the whole install
with 1603, or 1625 outside an elevated context. That is precisely the stateful
machinery this tool exists to avoid.

### Should I build `.msi` or `.nupkg`?

`.msi`, unless something in your chain specifically requires Chocolatey. The
decisive reason: for `--nupkg`, your preinstall scripts become
`chocolateyBeforeModify.ps1`, and Chocolatey only fires that hook on upgrade or
uninstall — **never on a fresh install**. That is a Chocolatey engine limitation.
`sbin-installer` runs it unconditionally, and the MSI path runs preinstall on
every install.

### Does cimipkg reboot or log users out for me?

No. `postinstall_action` is nupkg-only and merely emits an advisory `Write-Host`
line. MSI builds ignore it entirely, and every cimipkg MSI sets
`REBOOT=ReallySuppress`. Reboot orchestration belongs to your deployment system.

### Do I need to be an administrator to build a package?

No. Building needs no elevation. Installing the resulting MSI does.

### Are the GitHub releases signed?

No. Release artifacts are built by a public GitHub Actions workflow and
published unsigned, with signing instructions in the release notes. Sign them
with your own certificate before distributing them internally.

### Which files should I put in `.gitignore`?

`.env` and `build/`. Everything else in the project directory — the manifest,
the payload, the scripts — is the point of keeping these directories in version
control.
