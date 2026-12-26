# Cookbook

Six complete packages, each one buildable as written. They are ordered from
simplest to most involved.

---

## 1. Payload-only: drop files into Program Files

The simplest useful package. No scripts — the MSI lays the payload down and
that is the whole job. This is the direct equivalent of a munkipkg project with
a `payload/` and no `scripts/`.

```text
acme-templates/
├── build-info.yaml
└── payload/
    ├── Corporate.dotx
    └── Presets/
        └── colours.json
```

`build-info.yaml`:

```yaml
product:
  name: AcmeTemplates
  version: ${TIMESTAMP}
  developer: Acme Corporation
  identifier: com.acme.templates
  description: Corporate document templates and colour presets
install_location: C:\Program Files\Acme\Templates
```

```powershell
cimipkg acme-templates
```

Result: `acme-templates\build\AcmeTemplates-2026.09.03.1417.msi`, which installs

```text
C:\Program Files\Acme\Templates\Corporate.dotx
C:\Program Files\Acme\Templates\Presets\colours.json
```

Because every file carries a synthetic `File.Version` equal to the package
version, a rebuild always overwrites what is on disk. Re-running the *same*
build is a no-op.

---

## 2. Scripts-only: configure without shipping files

No payload at all. The package exists to run PowerShell. On macOS you would
write a payload-free package whose postinstall does the work; this is that.

```text
acme-power-policy/
├── build-info.yaml
└── scripts/
    ├── postinstall01-power-plan.ps1
    └── uninstall.ps1
```

`build-info.yaml`:

```yaml
product:
  name: AcmePowerPolicy
  version: 2026.09.03
  developer: Acme Corporation
  identifier: com.acme.powerpolicy
  description: Sets the high-performance power plan and disables sleep on AC
```

Note there is no `install_location`. With no payload files that is fine — the
package builds as a payload-free MSI with a registry marker component.

`scripts/postinstall01-power-plan.ps1`:

```powershell
$ErrorActionPreference = 'Stop'

$highPerf = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
powercfg /setactive $highPerf
powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 20

Write-Host "Power plan set to High performance"
exit 0
```

`scripts/uninstall.ps1`:

```powershell
$balanced = '381b4222-f694-41f0-9685-ff5bb260df2e'
powercfg /setactive $balanced
Write-Host "Power plan reverted to Balanced"
```

```powershell
cimipkg acme-power-policy
```

The postinstall runs as `LocalSystem` on every install, fresh or repeat. A
non-zero exit fails the install and rolls it back — hence the explicit `exit 0`.
The uninstall script runs only on a real `msiexec /x`, never when a newer build
supersedes this one.

---

## 3. Wrapping a vendor MSI

The vendor ships their own installer and you need it deployed silently with
specific switches. Leave `install_location` empty so the payload stages to a
temp directory, then drive the vendor installer from the postinstall.

```text
acme-vendor-app/
├── build-info.yaml
├── payload/
│   └── VendorApp-14.2.1-x64.msi
└── scripts/
    └── postinstall.ps1
```

`build-info.yaml`:

```yaml
product:
  name: VendorApp
  version: 14.2.1
  developer: Vendor Software Inc
  identifier: com.vendor.app
  description: VendorApp 14.2.1, silent enterprise deployment
```

`scripts/postinstall.ps1`:

```powershell
$ErrorActionPreference = 'Stop'

$installer = Get-ChildItem -LiteralPath $payloadRoot -Filter '*.msi' | Select-Object -First 1
if (-not $installer) { throw "No vendor MSI found in $payloadRoot" }

$log = Join-Path $env:ProgramData 'ManagedInstalls\logs\packages\VendorApp\vendor-msi.log'
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
$args = @('/i', "`"$($installer.FullName)`"", '/qn', '/norestart', 'ALLUSERS=1', 'ACCEPT_EULA=1', '/l*v', "`"$log`"")

$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $args -Wait -PassThru -NoNewWindow
if ($p.ExitCode -notin @(0, 3010)) {
    throw "VendorApp installer failed with exit code $($p.ExitCode)"
}

Write-Host "VendorApp installed (exit $($p.ExitCode))"
exit 0
```

Because `install_location` is empty, the wrapper sets `ARPSYSTEMCOMPONENT=1` and
hides itself from Programs and Features — the user sees only the vendor's own
entry, not two rows for the same software.

Exit code 3010 means "success, reboot required". Accept it explicitly; the
wrapper suppresses reboots itself.

---

## 4. Wrapping a vendor EXE with a blocking-process check

Same shape, but the vendor ships an EXE and refuses to install while the app is
running.

```text
acme-editor/
├── build-info.yaml
├── payload/
│   └── AcmeEditor-Setup-9.4.exe
└── scripts/
    ├── preinstall.ps1
    └── postinstall.ps1
```

`build-info.yaml`:

```yaml
product:
  name: AcmeEditor
  version: 9.4.0
  developer: Acme Corporation
  identifier: com.acme.editor
  description: Acme Editor 9.4, unattended install
blocking_applications:
  - AcmeEditor.exe
```

`blocking_applications` is metadata for the managing client — cimipkg does not
enforce it, so do the check yourself.

`scripts/preinstall.ps1`:

```powershell
Get-Process -Name 'AcmeEditor' -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "Closing AcmeEditor (PID $($_.Id))"
    try { [void]$_.CloseMainWindow() } catch { }
    Start-Sleep -Seconds 3
    if (-not $_.HasExited) { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
}
exit 0
```

`scripts/postinstall.ps1`:

```powershell
$ErrorActionPreference = 'Stop'

$setup = Join-Path $payloadRoot 'AcmeEditor-Setup-9.4.exe'
$p = Start-Process -FilePath $setup -ArgumentList '/VERYSILENT','/NORESTART','/SUPPRESSMSGBOXES' -Wait -PassThru -NoNewWindow

if ($p.ExitCode -ne 0) {
    throw "AcmeEditor setup failed with exit code $($p.ExitCode)"
}
exit 0
```

The preinstall runs *before* `InstallValidate`, which is exactly where you want
process termination — see [Scripts](Scripts) for why. Remember it is an
immediate action and may run unelevated under an attended double-click, so keep
HKLM writes in the postinstall.

---

## 5. Delivering files into every user profile

User profiles are per-user and cannot be named as one `install_location`. The
pattern is: stage the files
somewhere machine-wide, then have a postinstall fan them out.

```text
acme-user-config/
├── build-info.yaml
├── payload/
│   └── acme-settings.json
└── scripts/
    └── postinstall.ps1
```

`build-info.yaml`:

```yaml
product:
  name: AcmeUserConfig
  version: ${TIMESTAMP}
  developer: Acme Corporation
  identifier: com.acme.userconfig
  description: Seeds Acme settings into existing and future user profiles
install_location: C:\ProgramData\Acme\Seed
```

`scripts/postinstall.ps1`:

```powershell
$ErrorActionPreference = 'Stop'

$source = Join-Path $payloadRoot 'acme-settings.json'
$relative = 'AppData\Roaming\Acme\settings.json'

$profileRoot = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').Default
if (-not $profileRoot) { $profileRoot = 'C:\Users' }

$skip = @('Public','Default User','All Users')

Get-ChildItem -Path (Split-Path $profileRoot -Parent) -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin $skip } |
    ForEach-Object {
        $dest = Join-Path $_.FullName $relative
        $parent = Split-Path $dest -Parent
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        Copy-Item -LiteralPath $source -Destination $dest -Force
        Write-Host "Seeded $dest"
    }

exit 0
```

Two things to understand about this pattern.

It only covers profiles that exist **at install time**. To cover future users,
copy to `C:\Users\Default` explicitly — the template Windows copies for each new
profile. It is hidden, so `Get-ChildItem` without `-Force` does not list it.

The script runs as `LocalSystem`, which can write anywhere under `C:\Users` but
has no user hive loaded. If you need `HKCU`, you must load each user's
`NTUSER.DAT` with `reg load` explicitly, or ship the change as a per-user
login-time payload rather than an install-time one.

---

## 6. A signed package with secrets from `.env`

An agent that ships a binary, registers a scheduled task, and needs an API key
that must not be committed.

```text
acme-agent/
├── build-info.yaml
├── .env                  gitignored
├── .gitignore
├── payload/
│   ├── AcmeAgent.exe
│   └── AcmeAgent.Tasks.xml
└── scripts/
    ├── preinstall01-stop-task.ps1
    ├── postinstall01-config.ps1
    ├── postinstall02-register-task.ps1
    └── uninstall.ps1
```

`.gitignore`:

```text
.env
build/
```

`build-info.yaml`, committed:

```yaml
product:
  name: AcmeAgent
  version: ${TIMESTAMP}
  developer: Acme Corporation
  identifier: com.acme.agent
  description: Acme endpoint agent, version ${version}
  url: https://www.example.com/acme-agent
install_location: C:\Program Files\AcmeAgent
key_path: AcmeAgent.exe
signing_certificate: ${SIGNING_CERT_SUBJECT}
signing_thumbprint: ${SIGNING_CERT_THUMBPRINT}
category: Agents
```

`.env`, gitignored:

```text
SIGNING_CERT_SUBJECT=Contoso Enterprise Code Signing
SIGNING_CERT_THUMBPRINT=0000000000000000000000000000000000000000
ACME_API_KEY=replace-with-the-real-key
ACME_API_BASE=https://api.example.com/v2
```

`scripts/preinstall01-stop-task.ps1`:

```powershell
Get-ScheduledTask -TaskName 'AcmeAgent Nightly' -ErrorAction SilentlyContinue |
    Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
exit 0
```

You do not need to kill `AcmeAgent.exe` yourself — because the payload contains
an `.exe`, cimipkg auto-injects a lock-release preamble that stops matching
scheduled tasks and kills running instances under `%ProgramFiles%` before the
payload copy.

`scripts/postinstall01-config.ps1`:

```powershell
$ErrorActionPreference = 'Stop'

$config = @{
    apiBase = '${ACME_API_BASE}'
    apiKey  = '${ACME_API_KEY}'
    version = $env:CIMIAN_VERSION
} | ConvertTo-Json

$configDir = Join-Path $env:ProgramData 'Acme\Agent'
if (-not (Test-Path -LiteralPath $configDir)) {
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
}
Set-Content -LiteralPath (Join-Path $configDir 'config.json') -Value $config -Encoding UTF8
```

`scripts/postinstall02-register-task.ps1`:

```powershell
$ErrorActionPreference = 'Stop'

$xml = Get-Content -LiteralPath (Join-Path $payloadRoot 'AcmeAgent.Tasks.xml') -Raw
Register-ScheduledTask -Xml $xml -TaskName 'AcmeAgent Nightly' -Force | Out-Null
Write-Host "Registered AcmeAgent Nightly"
exit 0
```

`scripts/uninstall.ps1`:

```powershell
Get-ScheduledTask -TaskName 'AcmeAgent Nightly' -ErrorAction SilentlyContinue |
    Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $env:ProgramData 'Acme\Agent') -Recurse -Force -ErrorAction SilentlyContinue
```

Build it:

```powershell
cimipkg acme-agent
```

### The one thing to verify before shipping this

`${ACME_API_KEY}` is substituted from the `.env` file at build time. If the key
is missing from `.env`, **cimipkg does not warn you** — the literal text
`${ACME_API_KEY}` ships inside a single-quoted PowerShell string and every
endpoint writes a config file containing that placeholder as its credential.
The package installs cleanly and the agent authenticates against nothing,
forever.

Check the built package before you publish it. The cheapest gate is to check the
sources against the environment first:

```powershell
$env = Get-Content acme-agent\.env | Where-Object { $_ -match '^\s*[^#]' } | ForEach-Object { ($_ -split '=',2)[0].Trim() }
$used = Select-String -Path acme-agent\scripts\*.ps1 -Pattern '\$\{([A-Za-z_][A-Za-z0-9_]*)\}' -AllMatches |
    ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$missing = $used | Where-Object { $_ -notin $env }
if ($missing) { throw "Unresolved placeholders in scripts: $($missing -join ', ')" }
```

### Building it in CI

Skip the `.env` entirely and pass values through prefixed environment variables
and CLI flags:

```powershell
$env:CIMIPKG_ACME_API_KEY = $secretFromVault
$env:CIMIPKG_ACME_API_BASE = 'https://api.example.com/v2'
cimipkg --sign-thumbprint $env:SIGNING_THUMBPRINT --skip-import acme-agent
```

Then reference `${CIMIPKG_ACME_API_KEY}` in the script, not `${ACME_API_KEY}` —
the `CIMIPKG_` prefix is retained in the key. Only prefixed variables are merged
into script substitution; that namespacing is what stops arbitrary CI
environment variables from leaking into shipped scripts.
