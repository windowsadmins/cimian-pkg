# Scripts

cimipkg packages carry PowerShell hooks that run around the payload copy. This
is the direct analogue of munkipkg's `scripts/preinstall` and
`scripts/postinstall` — same idea, PowerShell instead of shell, and with one
extra hook (`uninstall`) that macOS flat packages have no equivalent for.

## The hooks

| File pattern | When it runs (MSI) | Context |
|---|---|---|
| `scripts/preinstall*.ps1` | Before the payload is laid down, before `InstallValidate` | Immediate custom action — runs in the launching process's security context |
| `scripts/postinstall*.ps1` | After the payload is on disk and the product is registered, before `InstallFinalize` | Deferred, no-impersonate — runs as `LocalSystem` |
| `scripts/uninstall*.ps1` | On a genuine uninstall only | Deferred, no-impersonate — runs as `LocalSystem` |

Discovery is `Directory.GetFiles(scriptsDir, "<pattern>", TopDirectoryOnly)`, so
subdirectories of `scripts/` are never searched. Anything that is not `.ps1` is
not a hook.

### Ordering and combination

Multiple scripts per phase are supported and are the normal way to keep a
package readable:

```text
scripts/
  preinstall01-stop-service.ps1
  preinstall02-clear-cache.ps1
  postinstall01-register-task.ps1
  postinstall02-seed-config.ps1
  uninstall.ps1
```

Files matching a phase's glob are sorted by filename and concatenated into **one** script per phase at build time.
Each contributing file is preceded by a comment line naming it:

```powershell
# === Included from: preinstall01-stop-service.ps1 ===
```

Because they are concatenated into one script and run in one PowerShell process,
they share scope. A variable or function defined in `postinstall01` is visible
in `postinstall02`. There is no isolation between them — and equally, an
`exit 1` in the first one ends the whole phase.

Numbers in filenames are compared character by character, not as numbers, so
`preinstall10.ps1` sorts before `preinstall2.ps1`. Zero-pad (`01`, `02`, `10`).

### The uninstall glob differs between formats

For MSI, the pattern is `uninstall*.ps1` — multiple uninstall scripts combine
just like the other phases. For `--nupkg`, the lookup is for exactly
`scripts/uninstall.ps1`; a file called `uninstall01.ps1` is ignored entirely.
If you build both formats from one project, name the file exactly
`uninstall.ps1`.

## Interpreter

The interpreter is resolved **at install time on the endpoint**, not baked in at
build time:

1. Default to Windows PowerShell 5.1 at
   `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`.
2. If `%ProgramW6432%\PowerShell\7\pwsh.exe` exists, use that instead.
3. Otherwise, if `%ProgramW6432%\PowerShell\7-preview\pwsh.exe` exists, use that.

There is no `PATH` lookup and no registry read, so a `pwsh` installed somewhere
non-standard will not be found.

The practical rule: **write 5.1-compatible scripts**. A script that only runs
under 7 will fail on any endpoint without PowerShell 7 installed. If you
genuinely need 7, `#Requires -Version 7` will now be honoured where pwsh is
present rather than silently misbehaving under 5.1 — but the package still
fails on machines without it.

The invocation is:

```text
cmd.exe /c ""<psExe>" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<tmpFile>" > "<tmpFile>.log" 2>&1"
```

`-NoProfile` means no profile scripts run. `-NonInteractive` means anything that
prompts will fail rather than hang. `-ExecutionPolicy Bypass` means execution
policy is not a factor. The `cmd.exe` wrapper exists to redirect stdout and
stderr into the sidecar log; the window is hidden, so console output would
otherwise be lost.

## How the script gets to the endpoint

The combined script is not a file in the MSI's payload. It is base64-encoded
(UTF-8 **with** a BOM) and stored in the MSI's `Binary` table, in a row named
after its custom action. The action launches PowerShell directly with a short
bootstrap that reads that row through the `WindowsInstaller.Installer` COM
object, writes the script to `%TEMP%\cimian-<Action>-<random>.ps1`, runs it,
copies the log and deletes the temp files.

The BOM matters: without it, PowerShell 5.1 invoked with `-File` falls back to
the system ANSI code page and mis-parses non-ASCII content.

No VBScript is involved, so packages install on Windows Sandbox and on images
where the VBScript feature has been removed.

## Environment and variables available to your script

### Injected PowerShell variables

A header is inserted into every combined script, at a syntactically legal
position (after comments, `#Requires`, attributes, `using` statements and any
leading `param()` block). Do not use a `param()` block in preinstall scripts of
packages that ship an `.exe`, or in any file after the first of a phase: other
code ends up ahead of it and the build fails to parse the script.

| Variable | Value |
|---|---|
| `$payloadRoot` | The directory the payload was laid into |
| `$payloadDir` | Same value as `$payloadRoot` |
| `$installLocation` | Same value as `$payloadRoot` |

For a copy-type package (non-empty `install_location`) these are hardcoded at
build time to the resolved install directory. For an installer-type package
(empty `install_location`) they are resolved at install time from
`$env:CIMIAN_INSTALLDIR`, falling back to `$PWD.Path`.

All three names are aliases of one value. `$payloadRoot` is the one to use.

### Environment variables

Set by the custom action before PowerShell launches:

| Variable | Value |
|---|---|
| `CIMIAN_INSTALLDIR` | The resolved `INSTALLDIR` — the payload root |
| `CIMIAN_PHASE` | `install` or `uninstall` |
| `CIMIAN_VERSION` | The MSI `ProductVersion` (the three-field converted version, not the full one) |

`CIMIAN_PHASE` is `install` for preinstall and postinstall and `uninstall` for
uninstall. There is no
"upgrade" or "fresh install" phase value — cimipkg MSIs do not participate in
version-gated major upgrades, so those distinctions never existed in a
meaningful form.

### Working directory

**Do not rely on it.** No working directory is set for the script process; it
inherits whatever `msiexec` had, which in practice is a system directory. Always
build paths from `$payloadRoot` or an absolute path. A script that does
`Copy-Item .\config.json ...` will not find the file.

## Exit codes

| Phase | Non-zero exit |
|---|---|
| `preinstall` | **Fails the custom action, which fails the install.** msiexec surfaces it as 1603 (or 1720 with the "a script required for this install to complete could not be run" wording) |
| `postinstall` | **Fails the custom action, which fails the install.** Because the action is sequenced before `InstallFinalize`, the whole install rolls back cleanly |
| `uninstall` | **Ignored.** The action carries the continue flag, so a broken uninstall script cannot wedge a removal |

This is deliberate. A failing install-phase script must produce a real failure so
the managing client records a failed install, rather than a phantom success that
install checks then contradict forever.

When an action fails, check its return value in the msiexec log and read the
sidecar log for the phase.

Only the uninstall action carries `msidbCustomActionTypeContinue` (+64);
preinstall and postinstall do not.

### Making a script that should not fail the install

Because non-zero fails the install, guard anything optional:

```powershell
try {
    Register-ScheduledTask -Xml $xml -TaskName 'AcmeAgent Nightly' -Force | Out-Null
} catch {
    Write-Host "Could not register scheduled task: $($_.Exception.Message)"
}
exit 0
```

An explicit `exit 0` at the end of a postinstall is good practice, since
PowerShell's exit code otherwise reflects the last native command's status.

## Logging

Everything the script writes to stdout and stderr is captured.

| Destination | Content |
|---|---|
| `%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\preinstall.log` | Full captured output of the preinstall phase |
| `%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\postinstall.log` | Full captured output of the postinstall phase |
| `%ProgramData%\ManagedInstalls\logs\packages\<ProductName>\uninstall.log` | Full captured output of the uninstall phase |

`<ProductName>` is `product.name` with the characters `\ / : * ? " < > | { }`
replaced by underscores. The directory is created after the script finishes;
failing to create it or to copy the log does not fail the action.

Script output is not written to the msiexec log. The log shows the action and
its return code:

```powershell
msiexec /i "build\AcmeAgent-2026.09.03.msi" /qn /l*v "$env:TEMP\acme-install.log"
```

Then search that log for the action name:

```powershell
Select-String -Path "$env:TEMP\acme-install.log" -Pattern 'CimianPostinstall'
```

## Why preinstall runs so early

The preinstall custom action is sequenced at 1398 — before `InstallValidate`
(1400), not just before `InstallInitialize`. That is not arbitrary.

When the payload contains an `.exe` that a running service currently holds open,
`InstallValidate` detects the lock and tries to show a Files-In-Use dialog. With
restart-manager control disabled and a windowless service, there is no dialog to
show, and `InstallValidate` sits through a roughly 110-second timeout before
falling through. Running preinstall first — which is where you stop the service
— means `InstallValidate` sees nothing locked.

The cost of being that early is that the preinstall action must be *immediate*,
and an immediate custom action runs in the launching process's security context.
Under an elevated launcher (a managing client running as SYSTEM, an elevated
`msiexec`) that is SYSTEM. Under a non-elevated double-click it is the user's
unelevated token even though the install itself elevates. **Do not write to HKLM
from a preinstall script** if attended double-click installs are a supported
path for your package — do it from postinstall, which runs as `LocalSystem`
regardless of how the MSI was launched.

## Automatic lock release for payload executables

If the payload contains at least one `.exe` and `scripts/` contains at least one
`.ps1` (any phase), cimipkg injects a preamble at the top of the preinstall
action, even when there is no preinstall script of your own. A package with no
`.ps1` scripts gets no lock release. For each payload `.exe` name it:

- stops scheduled tasks whose action executes that binary, and
- kills running instances of that binary located under `%ProgramFiles%` or
  `%ProgramFiles(x86)%`, excluding the process tree that is running the install.

Without this, a self-updating tool whose binary is held open by its own
scheduled task gets its replacement deferred by `MoveFileEx` until the next
reboot: the registration and receipt advance while the on-disk `.exe` stays
stale, and the item loops forever.

The names are baked in at build time from the payload. Nothing is configurable
here.

The preamble sets `$ErrorActionPreference = 'SilentlyContinue'`, and that setting
carries into your preinstall script. Set `$ErrorActionPreference` yourself if you
need errors to stop the script.

## Placeholder substitution in scripts

`${NAME}` placeholders in script bodies are replaced from the `.env` file and
`CIMIPKG_`-prefixed environment variables only — no built-in date tokens, no
general environment fallback. Unresolved placeholders are left literal and the
build still succeeds. Read [Variable Substitution](Variable-Substitution) before
you put a credential placeholder in a script.

## Script signing

If a signing certificate is configured, the *combined* script for each phase is
Authenticode-signed at build time, before it is base64-encoded. The temp `.ps1`
written at install time therefore already carries a valid signature block,
which is what keeps EDR and AV from flagging an unsigned script executing out of
`%TEMP%` under `msiexec`.

Signing failure here is non-fatal: it is logged as a warning and the script is
embedded unsigned. See [Signing](Signing).

## nupkg script mapping

For `--nupkg` builds the hooks map onto Chocolatey's own file names:

| Project script | Generated file |
|---|---|
| `preinstall*.ps1` | `chocolateyBeforeModify.ps1` |
| `postinstall*.ps1` | `chocolateyInstall.ps1` (after the payload-copy or vendor-installer block) |
| `uninstall.ps1` | `chocolateyUninstall.ps1` (appended to, or replacing, the generated uninstall logic) |

**Chocolatey limitation:** `chocolateyBeforeModify.ps1` only runs on upgrade or
uninstall — it does *not* fire on a fresh install. That is a Chocolatey engine
behaviour, not a cimipkg choice, and it is the single biggest reason to prefer
MSI output. `sbin-installer` runs the same file unconditionally before every
install.

In generated Chocolatey scripts, `$payloadRoot` and `$payloadDir` point at
`tools\payload` inside the unpacked package, and `$installLocation` is the
literal `install_location` value.
