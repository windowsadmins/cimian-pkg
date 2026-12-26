# Troubleshooting

Split into build-time failures (cimipkg exits 1) and install-time failures
(msiexec misbehaves on an endpoint).

## Log locations

| Log | Path | Contains |
|---|---|---|
| Build output | stdout / stderr | Add `--verbose` for debug detail and stack traces |
| MSI verbose log | Wherever you point `/l*v` | The full install sequence, with each script action and its return code. No script output |
| Script sidecar logs | `%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\{preinstall,postinstall,uninstall}.log` | The **complete** captured stdout and stderr of each phase |

Always install with a verbose log when diagnosing:

```powershell
msiexec /i "build\AcmeAgent-2026.09.03.msi" /qn /l*v "$env:TEMP\acme.log"
```

Then:

```powershell
Select-String -Path "$env:TEMP\acme.log" -Pattern 'CimianPreinstall|CimianPostinstall|CimianUninstall'
```

Script output is not written to the msiexec log. The log shows the action and
its return code; read the sidecar log for the output.

---

## Build-time failures

### `build-info.yaml not found in project directory.`

**Cause.** cimipkg was pointed at a directory without a manifest, or at the
wrong level of a nested tree. Only `build-info.yaml` is looked for — not
`build-info.json`, not `build-info.plist`, not `build_info.yaml`.

**Fix.** Point at the directory that directly contains `build-info.yaml`.

### `product.name is required` / `product.identifier is required`

**Cause.** The key is missing or empty in the YAML.

**Fix.** Set both. They are the only required keys.

### `Invalid version format: '<value>'`

**Cause.** `product.version` is not a date, semantic or simple version. Usually
an unresolved `${...}` placeholder left the literal token in the field.

**Fix.** Check that the placeholder resolves. `${TIMESTAMP}`, `${DATE}` and
`${DATETIME}` are built in; anything else must come from `.env`, a `CIMIPKG_`
environment variable, or the process environment. See
[Variable Substitution](Variable-Substitution).

### `Year <n> is out of valid range (2000-2100)` / `Month <n> is out of valid range`

**Cause.** A date-shaped version with an impossible component — usually a typo
like `2026.13.05`.

**Fix.** Correct the date. Note that a four-digit major outside 2000–2100 is not
treated as a date at all and falls through to semantic parsing, so `6000.5.4` is
accepted (and clamped to `255.5.4` for the MSI).

### `build-info 'supersedes' contains a value that is not a GUID: '<value>'`

**Cause.** An entry in the `supersedes` list is not parseable as a GUID.

**Fix.** Use the full braced or unbraced GUID form. This is deliberately fatal —
a silently-dropped entry would produce a package that never removes the
predecessor it was meant to replace.

### `<Action> script does not parse as PowerShell and would fail every install with MSI 1603.`

**Cause.** The combined script for that phase has a syntax error. The parser's
line-numbered errors follow the message.

Two things commonly cause this in a script that was fine before:

- A `${VAR}` placeholder was substituted with a value containing a quote,
  newline or backtick that broke the surrounding literal.
- Two scripts that each parse alone do not parse when concatenated — an unclosed
  brace or a here-string terminator that is not at column 0.

**Fix.** Read the reported line number **in the combined script**, not in your
source file. Check the substituted value. As an emergency bypass only:

```powershell
$env:CIMIAN_PKG_SKIP_SCRIPT_VALIDATION = '1'
```

Bypassing means the failure moves from your build to every endpoint.

### `makecab.exe failed (exit N) building 'product.cab'`

**Cause.** Payload files were locked, unreadable, or the resulting cabinet
exceeded the CAB format's hard limit. A single source file larger than the ~1.5 GB
segment threshold gets its own oversize cabinet, which is where the format limit
gets hit.

**Fix.** Close anything holding the payload open. For a genuinely huge single
file, split it at the source and reassemble in a postinstall.

### `signtool.exe runnable on this host's OS architecture not found.`

**Cause.** No Windows SDK signing tools are installed, or the only ones present
are the wrong architecture. cimipkg validates each candidate's PE machine type,
so a mislabelled or stale `signtool.exe` on `PATH` is rejected rather than used.

**Fix.** Install the "Windows SDK Signing Tools for Desktop Apps" component from
the Windows 10/11 SDK.

### `Failed to sign script <path>: ...`

**Cause.** `signtool` ran and failed. Usually: the certificate is not in a store
the build account can read, the private key is not accessible, the thumbprint
does not match anything, or the timestamp server was unreachable.

**Fix.** Confirm the certificate with:

```powershell
Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey } | Format-List Subject, Thumbprint, NotAfter
```

For a `LocalMachine` certificate, check the private key ACL grants the build
account access — that produces a signing failure, not a "not found" error.
Confirm outbound access to `http://timestamp.digicert.com`; the timestamp URL is
hardcoded.

If a placeholder in `signing_thumbprint` did not resolve, the literal `${...}`
text is non-empty, so cimipkg believes signing is configured and passes garbage
to `signtool`. Check that first.

### `NuGet is not installed or not in PATH.`

**Cause.** `--nupkg` requires `nuget.exe`.

**Fix.** Install the NuGet CLI and put it on `PATH`, or build the default MSI
format instead.

### `IntuneWinAppUtil.exe not found in PATH. Skipping .intunewin generation.`

**Cause.** The Microsoft Win32 Content Prep Tool is not on `PATH`.

**Note.** This is a warning, not an error. The build still exits 0 and the
`.msi`/`.nupkg` is still produced — only the `.intunewin` is missing. Check for
the file rather than trusting the exit code.

### The build succeeds but the package is missing files or scripts

Work through these:

| Symptom | Cause |
|---|---|
| Scripts did not run at all | Only `*.ps1` directly in `scripts/` are hooks. A `scripts/` directory of `.cmd` files produces an MSI with no script actions |
| One script was skipped | It did not match `preinstall*.ps1`, `postinstall*.ps1` or `uninstall*.ps1`, or it lives in a subdirectory of `scripts/` |
| Scripts ran in the wrong order | Filenames sort by name, not by number. Zero-pad: `01`, `02`, `10` |
| Payload is missing | An empty `payload/`, or only empty subdirectories, counts as no payload. Empty directories are never created at the destination |
| `uninstall01.ps1` ignored in a nupkg build | The nupkg path looks for exactly `uninstall.ps1` |
| A `build-info.yaml` key had no effect | Unmatched properties are ignored silently. Check spelling against [Configuration](Configuration) |
| Placeholders still literal in the shipped script | Substitution is fail-soft and silent. See below |

### Placeholders shipped unresolved

**Symptom.** The package installs cleanly, but the deployed script or config
contains the literal text `${SOMETHING}` and behaves as though the value were
empty.

**Cause.** cimipkg leaves an unresolved `${NAME}` in place and does not warn.
There is no strict mode.

The most common reasons a placeholder does not resolve:

- The variable is in the process environment but **not** prefixed with
  `CIMIPKG_`. Script substitution only sees `.env` entries and `CIMIPKG_`-prefixed
  variables. The manifest sees the whole environment, but scripts do not.
- The `.env` entry exists but the value is empty. A manifest field skips it and
  falls through; a script gets an empty string.
- The `.env` line has no `=`, or `=` at position 0, so it was skipped entirely.
- A built-in token was used in a script. `${TIMESTAMP}`, `${DATE}`,
  `${DATETIME}` and `${version}` are manifest-only.
- The syntax is wrong. Only `${NAME}` with a leading letter or underscore is
  matched. `$NAME`, `${NAME-2}`, `${env:NAME}` and `%NAME%` are all ignored.

**Fix.** Add a pipeline gate — see [Variable Substitution](Variable-Substitution)
for a snippet.

---

## Install-time failures

### 1603, and the log shows a script action failing

**Cause.** A preinstall or postinstall script exited non-zero. That fails the
custom action, which fails the install — deliberately, so a managing client
records a real failure rather than a phantom success.

**Fix.** Read the sidecar log:

```powershell
Get-Content "$env:ProgramData\ManagedInstalls\logs\packages\AcmeAgent\postinstall.log"
```

In the msiexec log, check the action's return value.

Remember PowerShell's exit code reflects the last native command unless you set
it. End scripts with an explicit `exit 0`.

### 1603 immediately, before any action runs

**Cause.** Often a pending reboot tripping the launch condition, or the
`AppSearch` file-locator probe. The launch condition produces a clear message in
the log:

```text
A pending Windows reboot must be completed before this Cimian package can be
installed. Please reboot the computer and run the installer again.
```

**Fix.** Reboot. To check whether a machine is in that state:

```powershell
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
```

If you must ship a package that ignores this, rebuild it with
`CIMIAN_PKG_DISABLE_LAUNCH_CONDITIONS=1` set on the build host.

### 1720, "a script required for this install to complete could not be run"

**Cause.** A script custom action failed. Check the action's return value in the
msiexec log and the sidecar log. A common case is a permissions problem in an
immediate preinstall.

**Fix.** Note the context difference. The **preinstall** action is immediate and
runs in the launching process's security context. Under an elevated launcher
that is SYSTEM; under a non-elevated Explorer double-click it is the user's
unelevated token even though the install itself elevates. A preinstall that
writes HKLM will fail on the attended path. Move HKLM writes to the postinstall,
which is deferred and no-impersonate and therefore always runs as `LocalSystem`.

### 1625, "this installation is forbidden by system policy"

**Cause.** An elevation problem, and historically a symptom of the repair path
being invoked outside an elevated context.

**Fix.** Install elevated. cimipkg never invokes `REINSTALL`, so if you see this
from a cimipkg MSI, something else in the delivery chain is triggering a repair.

### The install stalls for about two minutes at `InstallValidate`

**Cause.** A payload `.exe` is held open by a running service. `InstallValidate`
tries to show a Files-In-Use dialog; with restart-manager control disabled and a
windowless service there is no dialog to show, so it sits through a ~110-second
timeout.

**Fix.** This is what the preinstall action at sequence 1398 exists to prevent.
When `scripts/` holds at least one `.ps1`, payload `.exe` files get an
auto-injected lock-release preamble that stops
matching scheduled tasks and kills running instances under `%ProgramFiles%`. If
your binary lives elsewhere, or is held by a *service* rather than a scheduled
task, stop it explicitly in a `preinstall.ps1`:

```powershell
Stop-Service -Name 'AcmeAgent' -Force -ErrorAction SilentlyContinue
exit 0
```

### Files were not updated even though the install succeeded

**Cause.** Almost always: the same package version was reinstalled. A
byte-identical re-run of the same version is a maintenance no-op — the files are
already there, nothing changed, and cimipkg never invokes repair to force a
redundant copy.

**Fix.** Bump the version. Every new build stamps a new synthetic `File.Version`
on unversioned files and supersedes the previous product, giving a fresh
install. `${TIMESTAMP}` makes this automatic.

If you genuinely reinstalled a *different* version and files are still stale,
check that the version actually changed after MSI conversion — two builds in the
same hour can share a `ProductVersion`. Compare `CIMIAN_PKG_FULL_VERSION`
instead.

### A self-updating binary reports the new version but the file on disk is stale

**Cause.** The `.exe` was locked at install time, so Windows deferred the
replacement with `MoveFileEx` until the next reboot. Registration and receipts
advance while the on-disk binary does not, and the item loops forever.

**Fix.** The auto-injected lock release, present when `scripts/` holds at least
one `.ps1`, covers scheduled tasks and processes
under `%ProgramFiles%`. Anything outside that scope — a service, a binary
installed elsewhere — needs an explicit stop in `preinstall.ps1`.

### Multiple entries for the same product in Add/Remove Programs

**Cause.** The `UpgradeCode` changed between builds. It is derived from
`product.identifier`, so renaming the identifier moves it, and the new build
stops superseding the old one.

**Fix.** Add the old family's `UpgradeCode` to `supersedes`:

```yaml
supersedes:
  - "{0F5A2B31-88C2-4D77-9E62-5A1C3D9B4A10}"
```

Those rows carry the same ignore-remove-failure attribute as the primary row, so
a legacy product that is absent or broken is skipped rather than failing the
install.

### The package does not appear in Programs and Features at all

**Cause.** `install_location` is empty, making it an installer-type package,
which sets `ARPSYSTEMCOMPONENT=1`. This is intentional — such a package wraps a
vendor installer that registers its own entry, and two rows for the same software
is worse than one.

The package is still installed and still visible to MSI tooling reading the
registry. Only the Programs and Features UI hides it.

### A script cannot find a file it expects

**Cause.** The working directory is not set for script custom actions — it
inherits `msiexec`'s, typically a system directory.

**Fix.** Never use relative paths. Build every path from `$payloadRoot`:

```powershell
$config = Join-Path $payloadRoot 'settings.json'
```

### A script works locally but fails on the endpoint

Check these in order:

| Check | Why |
|---|---|
| Does it run under PowerShell 5.1? | The endpoint uses 5.1 unless PowerShell 7 is installed at the standard path. There is no `PATH` lookup for `pwsh` |
| Does it depend on a profile? | Scripts run with `-NoProfile` |
| Does it prompt for anything? | Scripts run with `-NonInteractive`; a prompt fails rather than hanging |
| Does it need a user context? | Postinstall runs as `LocalSystem` with no user hive loaded. `HKCU` is not the installing user's hive |
| Does it need a mapped drive or network share? | `LocalSystem` has no mapped drives and authenticates as the machine account |
| Does it touch the desktop or a window? | It runs non-interactively in the install session; foreground UI APIs will not work |

### The uninstall script did not run

Two legitimate reasons:

- **A newer build replaced this one.** The uninstall action is guarded with
  `NOT UPGRADINGPRODUCTCODE`, so being superseded does not run it. Only an
  explicit `msiexec /x` does.
- **The nupkg path looked for `uninstall.ps1` exactly.** A file named
  `uninstall01.ps1` is picked up for MSI builds but ignored for `--nupkg`.

Also note a failing uninstall script is silently tolerated — the uninstall action
carries the continue flag — so an uninstall script that errors out
halfway leaves no failure signal. Check
`%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\uninstall.log`.

### The preinstall script never ran in a Chocolatey deployment

**Cause.** For `--nupkg` output, preinstall scripts become
`chocolateyBeforeModify.ps1`, and Chocolatey only fires that hook on upgrade or
uninstall — never on a fresh install.

**Fix.** Use the default MSI output, or deploy through
[sbin-installer](https://github.com/windowsadmins/sbin-installer), which runs
the file unconditionally before every install.
