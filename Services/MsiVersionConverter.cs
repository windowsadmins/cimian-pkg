using System.Text.RegularExpressions;

namespace Cimian.CLI.Cimipkg.Services;

/// <summary>
/// Converts version strings to MSI-compatible format.
/// MSI versions are limited to major.minor.build where:
///   major: 0-255
///   minor: 0-255
///   build: 0-65535
///
/// Date-based versions (YYYY.MM.DD or YYYY.MM.DD.HHMM, year 2000-2100) map to
/// YY.month.(day * 100 + HH) with YY = year - 2000; for example,
/// 2026.04.05.1423 becomes 26.4.514 and 2026.04.24 becomes 26.4.2400. Every
/// month uses the same layout so a later date always sorts higher. The minute
/// component is dropped to stay within the build field's 0–65535 range.
/// The full original version is preserved in CIMIAN_PKG_FULL_VERSION property.
/// </summary>
public static partial class MsiVersionConverter
{
    /// <summary>
    /// Convert a version string to MSI-compatible format.
    /// Returns (msiVersion, fullVersion) where fullVersion is the original.
    /// </summary>
    public static (string MsiVersion, string FullVersion) Convert(string version)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(version);

        var fullVersion = version.Trim();

        // Strip SemVer build metadata (+anything) before parsing
        var plusIdx = fullVersion.IndexOf('+');
        var parseable = plusIdx >= 0 ? fullVersion[..plusIdx] : fullVersion;

        // Try date-based: YYYY.MM.DD or YYYY.MM.DD.HHMM or YYYY.MM.DD.revision
        var dateMatch = DateVersionRegex().Match(parseable);
        if (dateMatch.Success)
        {
            var year = int.Parse(dateMatch.Groups[1].Value);
            var month = int.Parse(dateMatch.Groups[2].Value);
            var day = int.Parse(dateMatch.Groups[3].Value);
            var suffix = dateMatch.Groups[4].Success ? int.Parse(dateMatch.Groups[4].Value) : 0;

            if (VersionParser.IsDateBasedVersion(parseable) && month is >= 1 and <= 12 && day is >= 1 and <= 31)
            {
                var major = year - 2000; // 2026 → 26 (fits in 0-255)
                var build = day * 100 + suffix / 100; // suffix is HHMM; no suffix is hour 00

                // A very large revision suffix would overflow the build field
                if (build > 65535)
                {
                    build = day * 100;
                }

                return ($"{major}.{month}.{build}", fullVersion);
            }
        }

        // Try semantic: X.Y.Z or X.Y.Z.W (may have prerelease suffix)
        var semMatch = SemanticVersionRegex().Match(parseable);
        if (semMatch.Success)
        {
            var major = int.Parse(semMatch.Groups[1].Value);
            var minor = int.Parse(semMatch.Groups[2].Value);
            var patch = semMatch.Groups[3].Success ? int.Parse(semMatch.Groups[3].Value) : 0;

            // Clamp to MSI limits
            major = Math.Min(major, 255);
            minor = Math.Min(minor, 255);
            patch = Math.Min(patch, 65535);

            return ($"{major}.{minor}.{patch}", fullVersion);
        }

        // Fallback: try to use as-is, or default to 1.0.0
        return IsValidMsiVersion(parseable) ? (parseable, fullVersion) : ("1.0.0", fullVersion);
    }

    /// <summary>
    /// Validate whether a version string is MSI-compatible.
    /// </summary>
    public static bool IsValidMsiVersion(string version)
    {
        var match = MsiVersionRegex().Match(version);
        if (!match.Success) return false;

        var major = int.Parse(match.Groups[1].Value);
        var minor = int.Parse(match.Groups[2].Value);
        var build = match.Groups[3].Success ? int.Parse(match.Groups[3].Value) : 0;

        return major <= 255 && minor <= 255 && build <= 65535;
    }

    [GeneratedRegex(@"^(\d{4})\.(\d{1,2})\.(\d{1,2})(?:\.(\d+))?$")]
    private static partial Regex DateVersionRegex();

    [GeneratedRegex(@"^(\d+)\.(\d+)(?:\.(\d+))?(?:[.-].*)?$")]
    private static partial Regex SemanticVersionRegex();

    [GeneratedRegex(@"^(\d+)\.(\d+)(?:\.(\d+))?$")]
    private static partial Regex MsiVersionRegex();
}
