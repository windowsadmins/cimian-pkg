# Variable substitution

cimipkg substitutes `${NAME}` placeholders at **build time**, in two separate
places with two separate rules: manifest fields in `build-info.yaml`, and the
bodies of script files. Read both halves — they do not resolve from the same
sources, and the failure mode when a placeholder does not resolve is quiet.

## The accepted syntax

One form, and only one:

```text
${NAME}
```

The pattern is `\$\{([A-Za-z_][A-Za-z0-9_]*)\}` in both the manifest expander
and the script processor. That means:

| Form | Substituted? |
|---|---|
| `${API_KEY}` | Yes |
| `${_internal}` | Yes — a leading underscore is legal |
| `${Api_Key_2}` | Yes |
| `$API_KEY` | **No.** Bare-`$` is never touched |
| `$(API_KEY)` | No |
| `%API_KEY%` | No |
| `${env:API_KEY}` | No — the colon is not in the character class |
| `${1}` | No — the first character must be a letter or underscore |
| `${API-KEY}` | No — hyphens are not in the character class |
| `$env:API_KEY` | No |

**Bare `$VAR` substitution does not exist and must not be reintroduced.** The
source is explicit about why: bare-`$` matching is indistinguishable from an
ordinary PowerShell variable, so combined with environment fallback it rewrote
things like `$Path` and `$azureTenantId` with build-agent values at pack time
and corrupted every embedded script into an install-time 1603. The braced form
is the documented contract and collides with nothing PowerShell normally writes
— `$env:X` and `${env:X}` both contain a colon and therefore never match.

Note the direct consequence: because `${NAME}` is *also* valid PowerShell for a
braced variable reference, an unsubstituted placeholder is still syntactically
valid PowerShell. See [When a placeholder does not resolve](#when-a-placeholder-does-not-resolve).

## Where values come from

### The `.env` file

If `--env <path>` is given, that file is used. Otherwise cimipkg looks for
`.env` in the project directory and uses it if present. A `--env` path that does
not exist is silently ignored, with no fallback to the project `.env`.

Parsing is deliberately simple, line by line:

- Blank lines are skipped.
- Lines whose first non-whitespace character is `#` are skipped.
- The line is split at the **first** `=`. A line with no `=`, or with `=` at
  position 0, is skipped.
- Key and value are trimmed of whitespace; the value is then trimmed of leading
  and trailing `'` and `"` characters.

Consequences worth knowing:

- There is no `export` keyword support, no multi-line values, no escape
  sequences, no `#` comment stripping from the end of a value line.
- Quote trimming is character-class based, not paired — `"abc'` trims both.
- Values containing `=` are fine; only the first `=` splits.
- Keys are stored case-insensitively.

```text
SIGNING_CERT_SUBJECT=Contoso Enterprise Code Signing
SIGNING_CERT_THUMBPRINT=0000000000000000000000000000000000000000
ACME_API_BASE=https://api.example.com/v2
```

`.env` should be in `.gitignore`. The whole point of the feature is that
`build-info.yaml` and your scripts stay committable while the secrets do not.

### `CIMIPKG_`-prefixed process environment variables

After the `.env` file is loaded, cimipkg walks the process environment and
merges in **only** variables whose name starts with `CIMIPKG_`. The prefix is
kept in the key, so a `CIMIPKG_API_KEY` environment variable resolves a
`${CIMIPKG_API_KEY}` placeholder — not `${API_KEY}`.

`.env` wins on conflict: a key already present from the file is not overwritten
by the environment.

The namespacing mirrors munkipkg's `MUNKIPKG_` convention and exists for a
security reason. Without it, every environment variable on a CI runner —
tokens, credentials, `PATH` — would be a candidate for injection into a script
body. With it, CI can still inject values without committing a `.env`:

```powershell
$env:CIMIPKG_API_KEY = $secretFromVault
cimipkg --skip-import my-package
```

### Built-in tokens

| Token | Expands to | Example |
|---|---|---|
| `${TIMESTAMP}` | `yyyy.MM.dd.HHmm` local time | `2026.09.03.1417` |
| `${DATE}` | `yyyy.MM.dd` local time | `2026.09.03` |
| `${DATETIME}` | `yyyy.MM.dd.HHmmss` local time | `2026.09.03.141733` |
| `${version}` | The resolved `product.version` | `2026.09.03` |

These are **manifest-only**. They are not available inside script bodies.

All three date tokens use the build host's local time, so a build agent in a
different time zone produces a different version. The release workflow pins
`TZ` for exactly this reason.

## Resolution in `build-info.yaml`

Expansion runs in two passes.

1. `product.version` is expanded first, so a `${version}` back-reference
   elsewhere sees the final value. `${version}` inside `product.version` itself
   is left literal — it has nothing to resolve to yet.
2. Every other expandable field is expanded, with `${version}` now available.

Within a single placeholder, the lookup order is:

1. Built-in tokens (`TIMESTAMP`, `DATE`, `DATETIME`, `version`).
2. The `.env` / `CIMIPKG_` dictionary. An entry present but empty is skipped
   and resolution falls through.
3. The **full process environment**, by exact name. A value that is null or
   whitespace-only is skipped and resolution falls through.
4. Nothing matched — the literal `${NAME}` text is left in place.

Step 3 is a genuine difference from script substitution: the manifest expander
consults *any* environment variable, not just `CIMIPKG_`-prefixed ones. A
`build-info.yaml` containing `${USERNAME}` will pick up the build agent's
account name.

### Which manifest fields are expanded

Only these. A `${NAME}` anywhere else in the YAML stays literal.

| Field |
|---|
| `product.version` |
| `product.name` |
| `product.identifier` |
| `product.description` |
| `product.architecture` |
| `install_location` |
| `install_arguments` |
| `uninstall_arguments` |
| `signing_certificate` |
| `signing_thumbprint` |
| `upgrade_code` |
| `key_path` |

Notably **not** expanded: `product.developer`, `product.url`,
`product.copyright`, `product.license`, `product.tags`, `category`, `icon`,
`minimum_os_version`, `software_detection`, `valid_exit_codes`,
`blocking_applications`, `supersedes`, and every value inside `msi_properties`.

## Resolution in scripts

Script substitution is much narrower. When cimipkg combines your `preinstall*`,
`postinstall*` and `uninstall*` scripts, it replaces `${NAME}` from the
`.env` + `CIMIPKG_` dictionary **only**:

- No built-in tokens. `${TIMESTAMP}` in a script body is not substituted.
- No general process-environment fallback. An unprefixed environment variable is
  invisible to script substitution.
- If the dictionary is empty (no `.env`, no `CIMIPKG_` variables), the
  substitution pass returns the content completely untouched — nothing is
  scanned at all.

Which files are eligible for substitution depends on the code path:

| Path | Files processed |
|---|---|
| MSI (default) | The `preinstall*.ps1`, `postinstall*.ps1` and `uninstall*.ps1` files that are combined into custom actions |
| nupkg | The same hook scripts, as they are inlined into the generated Chocolatey scripts |
| pkg (deprecated) | Every file under `scripts/` with a `.ps1`, `.psm1`, `.psd1`, `.sh`, `.cmd` or `.bat` extension, recursively |

For MSI and nupkg builds, a helper module under `scripts/` is not processed and
not shipped — only the hook scripts are. See [Scripts](Scripts).

## When a placeholder does not resolve

This is the part that costs people a day.

**An unresolved placeholder is left literally in place. The build succeeds. No
error, no warning.** Resolution is fail-soft by design at every layer: the
manifest expander returns `match.Value` on a miss, and the script processor
returns `match.Value` on a miss. There is no strict mode and no flag to make an
unresolved placeholder fatal.

What that looks like downstream depends on where the placeholder was.

### In a script body

`${API_KEY}` is valid PowerShell — it is the braced form of a variable
reference. So the shipped script does not fail to parse; it runs, and the
variable is `$null`.

```powershell
$headers = @{ Authorization = "Bearer ${API_KEY}" }
Invoke-RestMethod -Uri $endpoint -Headers $headers
```

With `API_KEY` unresolved, that ships as-is, `${API_KEY}` evaluates to `$null`,
the header becomes `"Bearer "`, and every endpoint returns 400 or 401 — forever,
on every machine, while the package itself reports a clean install. The
pack-time PowerShell syntax validation cannot catch this, because there is
nothing syntactically wrong.

Inside a single-quoted PowerShell string it is worse still, because the literal
text `${API_KEY}` is sent verbatim as if it were the credential.

### In a manifest field

The literal token flows into whatever the field feeds:

- Unresolved in `signing_certificate` / `signing_thumbprint`: the value is
  non-empty, so cimipkg *believes* signing is configured and calls `signtool`
  with a nonsense certificate selector. `signtool` fails, and for the MSI itself
  that failure propagates and fails the build. For embedded scripts it is
  caught, logged as a warning, and the script is embedded unsigned.
- Unresolved in `product.version`: `VersionParser` throws
  `Invalid version format` and the build fails. This is the one case that fails
  loudly.
- Unresolved in `install_location`: the literal `${...}` becomes a path segment
  and you get a directory literally named with the placeholder text. If the
  whole value is unresolved, the build fails because it is not an absolute path.
- Unresolved in `upgrade_code`: `Guid.Parse` throws and the build fails.

### How to protect yourself

There is no built-in strict mode, so check for leftovers yourself. On a built
MSI, decode the embedded manifest (this covers manifest fields, not script
bodies):

```powershell
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$installer,@((Resolve-Path "build\AcmeAgent-2026.09.03.msi").Path,0))
$view = $db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@("SELECT Value FROM Property WHERE Property='CIMIAN_PKG_BUILD_INFO'"))
$null = $view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)
$record = $view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)
$encoded = $record.GetType().InvokeMember('StringData','GetProperty',$null,$record,@(1))
[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
```

Simpler in CI: check the scripts before building. Every script placeholder must
be a key in `.env` or a `CIMIPKG_` environment variable.

```powershell
$dotenv = @(if (Test-Path .env) { Get-Content .env | Where-Object { $_ -match '^\s*[^#\s][^=]*=' } | ForEach-Object { ($_ -split '=',2)[0].Trim() } })
$used = Select-String -Path scripts\*.ps1 -Pattern '\$\{([A-Za-z_][A-Za-z0-9_]*)\}' -AllMatches |
    ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$missing = $used | Where-Object { $_ -notin $dotenv -and -not ($_ -like 'CIMIPKG_*' -and (Test-Path "env:$_")) }
if ($missing) { throw "Unresolved placeholders: $($missing -join ', ')" }
```

The principle is what matters: cimipkg will not tell you, so your pipeline has
to.

## Related pack-time protections

Two guards exist for the *other* placeholder failure mode — a substituted value
that breaks the script.

- **Pack-time syntax validation.** Every combined script is parsed with the real
  PowerShell parser before it is embedded. A script that does not parse fails the
  build with the parser's own line-numbered errors, rather than failing every
  install with an opaque 1603. If no PowerShell engine is available, validation
  is skipped with a note and the build continues. Bypass with
  `CIMIAN_PKG_SKIP_SCRIPT_VALIDATION=1`.
- **Safe header injection.** The `$payloadRoot` variable header is inserted
  *after* any leading comments, `#Requires` directives, attributes, `using`
  statements and `param()` block, not blindly prepended — so a script that opens
  with `[CmdletBinding()] param()` still parses. The exception: do not use a
  `param()` block in preinstall scripts of packages that ship an `.exe`, or in
  any file after the first of a phase.
