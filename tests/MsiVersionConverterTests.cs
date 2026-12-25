using Cimian.CLI.Cimipkg.Services;
using Xunit;

namespace Cimian.Tests.Cimipkg;

public class MsiVersionConverterTests
{
    private static Version ProductVersion(string version)
        => Version.Parse(MsiVersionConverter.Convert(version).MsiVersion);

    [Theory]
    [InlineData("")]
    [InlineData(".0000")]
    [InlineData(".1200")]
    [InlineData(".2359")]
    public void Convert_DateVersions_IncreaseAcrossAYear(string time)
    {
        var previousDate = new DateTime(2026, 12, 31);
        var previous = ProductVersion($"{previousDate:yyyy.MM.dd}{time}");

        for (var date = new DateTime(2027, 1, 1); date <= new DateTime(2028, 1, 1); date = date.AddDays(1))
        {
            var current = ProductVersion($"{date:yyyy.MM.dd}{time}");
            Assert.True(current > previous,
                $"{date:yyyy.MM.dd}{time} -> {current} is not above {previousDate:yyyy.MM.dd}{time} -> {previous}");
            Assert.True(MsiVersionConverter.IsValidMsiVersion(current.ToString()), current.ToString());
            (previous, previousDate) = (current, date);
        }
    }

    [Theory]
    [InlineData("2027.02.28.2359", "2027.03.01.0000")]
    [InlineData("2027.01.31.1200", "2027.02.01")]
    [InlineData("2027.04.04.1200", "2027.04.05")]
    public void Convert_LaterDate_SortsHigher(string earlier, string later)
        => Assert.True(ProductVersion(later) > ProductVersion(earlier));

    [Theory]
    [InlineData("2027.01.15.1423", "27.1.1514")]
    [InlineData("2027.02.28.0905", "27.2.2809")]
    [InlineData("2026.04.05.1423", "26.4.514")]
    [InlineData("2026.12.24", "26.12.2400")]
    public void Convert_DateVersion_MapsToYearMonthDayHour(string version, string expected)
        => Assert.Equal(expected, MsiVersionConverter.Convert(version).MsiVersion);

    [Theory]
    [InlineData("6000.5.4", "255.5.4")]
    [InlineData("2101.1.1", "255.1.1")]
    [InlineData("1999.1.1", "255.1.1")]
    public void Convert_YearOutsideCalendarRange_IsNotADate(string version, string expected)
        => Assert.Equal(expected, MsiVersionConverter.Convert(version).MsiVersion);
}
