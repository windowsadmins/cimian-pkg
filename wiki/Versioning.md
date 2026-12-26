# Versioning

`product.version` is a string. cimipkg parses it, keeps the original for
filenames and metadata, and derives a normalized form for whichever package
format it is building. Windows Installer's three-field version limits are the
reason MSI needs a separate conversion.

## Accepted formats

Three shapes are recognized, tried in this order.

| Shape | Pattern | Example |
|---|---|---|
| Date-based (CalVer) | `YYYY.M.D` or `YYYY.M.D.revision` | `2026.09.03`, `2026.09.03.1417` |
| Semantic | `X.Y.Z`, `X.Y.Z.W`, with optional `-prerelease` and `+build` | `3.4.1`, `3.4.1.7`, `3.4.1-beta.2+abc123` |
| Simple | `X`, `X.Y`, `X.Y.Z`, `X.Y.Z.W` | `1`, `1.0`, `2.5.0.9` |

Anything else throws:

```text
Invalid version format: '<value>'. Expected YYYY.MM.DD, x.y.z, or x.y.z.w format.
```

An empty or whitespace version also throws. Since `product.version` defaults to
`1.0.0` when the key is absent, the usual way to hit this is an unresolved
`${...}` placeholder — see [Variable Substitution](Variable-Substitution).

### What counts as a date

A four-digit major only makes the version date-based if it is a plausible
calendar year, meaning **2000–2100 inclusive**. That gate exists so schemes like
Unity's `6000.5.4` fall through to semantic parsing instead of being rejected as
an out-of-range year.

Once a version *is* treated as a date, the month and day are validated: month
must be 1–12 and day 1–31, or the build fails. So a genuine typo like
`2026.13.05` is caught rather than silently reinterpreted.

Note that only the calendar shape is validated, not the actual calendar —
`2026.02.31` passes.

## Original versus normalized

| Value | Where it is used |
|---|---|
| Original | The package **filename**, and the MSI `CIMIAN_PKG_FULL_VERSION` property |
| Normalized | The nuspec `<version>` for `--nupkg` |
| MSI three-field | The MSI `ProductVersion` property, and the synthetic `File.Version` on unversioned payload files |

For date-based versions the original preserves zero-padding
(`2026.09.03`). In `.nupkg` and `.pkg` filenames the fourth component is read as
a number, so HHMM `0905` becomes `905` and `0000` is dropped. The nupkg
normalized form strips the zero-padding (`2026.9.3`) because
NuGet wants numeric components. Build metadata (`+abc123`) is preserved in the
original but dropped from the NuGet form, which ignores it anyway.

For MSI builds the manifest keeps the original version, so the embedded
`CIMIAN_PKG_BUILD_INFO` manifest and the MSI filename both show the real version
you authored. Only `ProductVersion` carries the converted form.

## Output filenames

| Format | Filename |
|---|---|
| `.msi` | `build\<product.name>-<version>.msi` |
| `.nupkg` | `build\<product.name>-<version>.nupkg` |
| `.pkg` | `build\<product.name>-<version>.pkg` |
| `.intunewin` | `build\<same stem>.intunewin` |

The name is `product.name`, not `product.identifier`. For `--nupkg`, NuGet
initially produces a file named after the identifier and cimipkg renames it.

## MSI version conversion

Windows Installer's `ProductVersion` is three fields with hard limits:

| Field | Range |
|---|---|
| major | 0–255 |
| minor | 0–255 |
| build | 0–65535 |

A version like `2026.09.03.1417` does not fit. The conversion is:

### Date-based versions

`YY = year - 2000`. Then:

Every date in every month maps to the same layout, `YY.month.(day*100 + HH)`, so
a later date sorts higher:

| Input | MSI `ProductVersion` |
|---|---|
| `2026.02.05.1423` | `26.2.514` |
| `2026.04.05.1423` | `26.4.514` |
| `2026.09.03` | `26.9.300` |

A version with no time counts as hour 00. **The minute component is dropped**:
`2026.04.24.1640` becomes `26.4.2416`, encoding day 24 and hour 16 but not
minute 40.

Two consequences follow directly:

- **Two builds in the same hour produce the same MSI `ProductVersion`.** They
  still differ in `ProductCode` and in `CIMIAN_PKG_FULL_VERSION`, and the
  filename still differs. But anything comparing `ProductVersion` alone cannot
  tell them apart.
- **MSI `ProductVersion` is lossy and must not be treated as the package
  version.** Read `CIMIAN_PKG_FULL_VERSION` for that.

This is exactly why cimipkg's `Upgrade` table row is deliberately *not*
version-gated. It uses `VersionMin='0.0.0'` with an empty `VersionMax` so that
it matches every version, and the most recent install always wins regardless of
whether two builds happened to collapse to the same three-field version. See
[Package Format](Package-Format).

### Semantic and simple versions

Each component is clamped to its field limit — major and minor to 255, patch to
65535 — and prerelease/build metadata is dropped.

| Input | MSI `ProductVersion` |
|---|---|
| `3.4.1` | `3.4.1` |
| `3.4.1-beta.2` | `3.4.1` |
| `6000.5.4` | `255.5.4` |
| `1.2` | `1.2.0` |

Clamping is silent. If you ship a major version above 255, every build from 256
onward reports `255` and MSI-level version comparison is meaningless for you —
another reason cimipkg does not gate on version.

### Fallback

If the string matches neither the date nor the semantic pattern but is already a
valid two- or three-field MSI version, it is used as-is. Otherwise the converter
returns `1.0.0`. A single-component version such as `5` is accepted by
`VersionParser` but becomes `ProductVersion` `1.0.0`; use at least `X.Y`.

## Synthetic file versions

Every payload file gets a `File.Version` in the MSI, whether or not it has one.

- For a PE file with a real version resource, the extracted
  `major.minor.build.revision` is used, each component clamped to 65535.
- For anything unversioned — `.ps1`, `.json`, `.txt`, images, data files — the
  package's MSI version is stamped on instead, padded out to four fields.
- If reading PE metadata fails (I/O error, access denied), a warning is logged
  and the synthetic fallback is used.

This is load-bearing. Without a `File.Version`, Windows Installer applies its
"unversioned versus user-modified" rule and **refuses to overwrite** a file it
believes was edited on disk. Stamping a version means rule 1 applies instead —
newer version wins — so a new cimipkg build always overwrites what is there. The
MSI is the source of truth for its payload.

The corollary: a rebuild of the *same* version is a no-op for files that are
already present and identical. Nothing changed, so nothing is re-copied, and
cimipkg never invokes the repair engine to force a redundant copy.

## Recommended scheme

Use `${TIMESTAMP}` unless you have a reason not to:

```yaml
product:
  version: ${TIMESTAMP}
```

That yields `2026.09.03.1417` — sortable, unambiguous, and it makes each build
distinguishable in the filename and in `CIMIAN_PKG_FULL_VERSION` even when the
three-field MSI version collapses. Remember that `${TIMESTAMP}` uses the build
host's **local** time; pin `TZ` on your build agents if you compare versions
across machines.

If you are repackaging vendor software, use the vendor's own version so your
package version means something to the people reading an inventory report.
