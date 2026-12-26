# CLI reference

`cimipkg` is a single root command with no subcommands. Its behaviour is
selected by flags.

```text
cimipkg [options] [project-directory]
```

## Argument

| Argument | Arity | Default | Meaning |
|---|---|---|---|
| `project-directory` | 0 or 1 | `.` | Path to the project directory containing `build-info.yaml`. Resolved to a full path before use |

A nonexistent directory prints `✗ Project directory not found: <path>` to stderr
and exits 1. A directory without `build-info.yaml` throws
`build-info.yaml not found in project directory.`

## Options

| Flag | Alias | Type | Default | Effect |
|---|---|---|---|---|
| `--verbose` | `-v` | switch | off | Raise the log level from Information to Debug, and print the stack trace on an error |
| `--nupkg` | — | switch | off | Build a Chocolatey-compatible `.nupkg` instead of an `.msi` |
| `--pkg` | — | switch | off | Build the legacy `.pkg` (zip) format. **Deprecated** — the source marks it for removal |
| `--intunewin` | — | switch | off | After the package is built, also wrap it as `.intunewin`. Works with both `.msi` and `.nupkg` |
| `--env <path>` | `-e` | string | auto-detect `.env` in the project directory | Path to the `.env` file used for `${NAME}` substitution. A path that does not exist is silently ignored, with no fallback to the project `.env` |
| `--sign-cert <subject>` | — | string | — | Certificate subject substring. Overrides `signing_certificate` |
| `--sign-thumbprint <sha1>` | — | string | — | Certificate SHA-1 thumbprint. Overrides `signing_thumbprint`. Takes precedence over a subject |
| `--skip-import` | — | switch | off | Suppress the post-build prompt offering to run `cimiimport` |
| `--create <path>` | `-c` | string | — | Scaffold a new project at `<path>` and exit. No package is built |
| `--resign <path>` | — | string | — | Re-sign an existing `.pkg` without recompressing, then exit. **Deprecated, `.pkg` only** |
| `--resign-cert <subject>` | — | string | — | Certificate subject for `--resign` |
| `--resign-thumbprint <sha1>` | — | string | — | Certificate thumbprint for `--resign` |
| `--help` | `-h`, `-?` | switch | — | Print help |
| `--version` | — | switch | — | Print the binary version |

`--verbose` is a global option; the rest are options on the root command.

### Mode precedence

The handler checks modes in a fixed order and returns after the first match:

1. `--create` — scaffolds and exits.
2. `--resign` — re-signs and exits.
3. Otherwise, build the project directory.

So `cimipkg --create foo --nupkg bar` scaffolds `foo` and never builds anything.

### Output format selection

| Flags | Format |
|---|---|
| none | `.msi` |
| `--nupkg` | `.nupkg` |
| `--pkg` | `.pkg` |
| `--pkg --nupkg` | `.pkg` (the version is parsed as for nupkg). Do not use both |

Only one package is ever produced per invocation. `--intunewin` is additive
rather than a format of its own.

## Exit codes

cimipkg has exactly two.

| Code | Meaning |
|---|---|
| `0` | Success — the package was built (or the project was created, or the package re-signed) |
| `1` | Any failure: project directory missing, `build-info.yaml` missing or unparseable, a required key empty, an invalid version, a malformed GUID in `supersedes`, a script that fails PowerShell syntax validation, `makecab` failure, `nuget` missing, signtool failure, or any other unhandled exception |

There is no distinct exit code per failure class. The message on stderr, prefixed
with `✗`, is the only discriminator. Run with `--verbose` to get the stack trace.

Note that a non-zero exit from `cimiimport` (launched by the post-build prompt)
is logged as a warning and does **not** change cimipkg's exit code — the package
was built successfully either way. Likewise a missing `IntuneWinAppUtil.exe`
logs a warning and exits 0.

External tools are bounded. `makecab`, `signtool`, `nuget` and
`IntuneWinAppUtil` are killed after 5 minutes and treated as failed. `cimiimport`
is killed after 10 minutes, and cimipkg then exits 1 although the package was
built.

## Environment variables

Read from the build host's process environment.

| Variable | Value | Effect |
|---|---|---|
| `CIMIPKG_*` | any | Merged into the `${NAME}` substitution dictionary for scripts and the manifest, with the prefix retained in the key. `.env` wins on conflict |
| `CIMIAN_PKG_SKIP_SCRIPT_VALIDATION` | `1` | Skip pack-time PowerShell parse validation of embedded scripts. Emergency bypass only |
| `CIMIAN_PKG_DISABLE_LAUNCH_CONDITIONS` | `1` | Omit the pending-reboot launch condition from generated MSIs. The tables are still created so the schema stays stable |
| any name | any | Also consulted as a fallback for `${NAME}` in **manifest** fields only — not in scripts |

## The post-build import prompt

After a successful build, cimipkg offers to hand the package to `cimiimport`:

```text
Do you want to import the new package into the Cimian repo? [y/N]:
```

| Condition | Behaviour |
|---|---|
| `--skip-import` given | Prompt suppressed entirely |
| stdin is redirected (CI, pipe, IDE run config) | Prompt skipped silently — the build never hangs |
| No answer within 60 seconds | Defaults to no |
| Answer is `y` or `yes`, case-insensitive | `cimiimport <package>` is launched with inherited stdio |
| Anything else | Skipped |

`cimiimport.exe` is looked for next to `cimipkg.exe` first, then on `PATH`. If it
is not found, a warning is logged and the step is skipped.

Use `--skip-import` explicitly in any automated context where stdin might still
be a TTY.

## Examples

Build an MSI from the current directory:

```powershell
cimipkg
```

Build a named project with debug logging:

```powershell
cimipkg --verbose my-package
```

Build and sign by thumbprint, non-interactively:

```powershell
cimipkg --sign-thumbprint 0000000000000000000000000000000000000000 --skip-import my-package
```

Build with a `.env` kept outside the project directory:

```powershell
cimipkg --env C:\secrets\build.env my-package
```

Build a Chocolatey package:

```powershell
cimipkg --nupkg my-package
```

Build an MSI and wrap it for Intune:

```powershell
cimipkg --intunewin my-package
```

Scaffold a new project:

```powershell
cimipkg --create C:\packages\acme-agent
```

## Output

On success, the last line is the package path, prefixed with a green check:

```text
✓ Package created: C:\packages\acme-agent\build\AcmeAgent-2026.09.03.msi
```

Errors go to stderr with a red `✗`. Informational logging goes to stdout with no
level prefix or timestamp — the formatter is deliberately plain so output can be
piped and grepped.
