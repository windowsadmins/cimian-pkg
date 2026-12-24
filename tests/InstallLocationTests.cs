using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Cimian.CLI.Cimipkg.Models;
using Cimian.CLI.Cimipkg.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using YamlDotNet.Serialization;

namespace Cimian.Tests.Cimipkg;

/// <summary>
/// Builds a real package and asks Windows Installer where it would put the files.
/// Only the costing actions run, so nothing is installed.
/// </summary>
public class InstallLocationTests
{
    [Theory]
    [InlineData(@"C:\CimipkgTest\Vendor\Widget", @"C:\CimipkgTest\Vendor\Widget\")]
    [InlineData(@"C:\", @"C:\")]
    [InlineData(@"C:\Windows\Fonts", @"C:\Windows\Fonts\")]
    [InlineData(@"C:\Program Files\MyApp", @"C:\Program Files\MyApp\")]
    [InlineData(@"C:\Program Files (x86)\MyApp", @"C:\Program Files (x86)\MyApp\")]
    [InlineData(@"C:\ProgramData\A\B", @"C:\ProgramData\A\B\")]
    public void BuiltPackage_ResolvesToTheDeclaredFolder(string location, string expected)
    {
        var project = Path.Combine(Path.GetTempPath(), $"cimipkg-location-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(Path.Combine(project, "payload"));
            File.WriteAllText(Path.Combine(project, "payload", "x.txt"), "x");
            var info = new BuildInfo { InstallLocation = location };
            info.Product.Name = "LocationTest";
            info.Product.Version = "2026.12.23.2330";
            info.Product.Identifier = "test.cimipkg.location";
            var builder = new MsiBuilder(
                NullLogger.Instance,
                new CodeSigner(NullLogger<CodeSigner>.Instance),
                new ScriptProcessor(NullLogger<ScriptProcessor>.Instance),
                new SerializerBuilder().Build());
            var msi = builder.Build(info, project, info.Product.Version, hasPayloadFiles: true, new Dictionary<string, string>());

            Assert.Equal(expected, ResolvedInstallDir(msi), ignoreCase: true);
        }
        finally
        {
            try { Directory.Delete(project, recursive: true); } catch { /* best effort */ }
        }
    }

    private static string ResolvedInstallDir(string msi)
    {
        const int silent = 2, ignoreMachineState = 1;
        MsiSetInternalUI(silent, IntPtr.Zero);
        Assert.Equal(0u, MsiOpenPackageExW(msi, ignoreMachineState, out var product));
        try
        {
            // The order the package's own sequence uses. SetInstallRoot is absent
            // for the known folders, where the call reports "not found" (1626).
            foreach (var action in new[] { "SetInstallRoot", "CostInitialize", "FileCost", "CostFinalize" })
            {
                var result = MsiDoActionW(product, action);
                Assert.True(result == 0 || (action == "SetInstallRoot" && result == 1626), $"{action} returned {result}");
            }

            var path = new StringBuilder(1024);
            var length = (uint)path.Capacity;
            Assert.Equal(0u, MsiGetTargetPathW(product, "INSTALLDIR", path, ref length));
            return path.ToString();
        }
        finally
        {
            MsiCloseHandle(product);
        }
    }

    [DllImport("msi.dll")] private static extern int MsiSetInternalUI(int level, IntPtr window);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiOpenPackageExW(string path, uint options, out uint product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiDoActionW(uint product, string action);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiGetTargetPathW(uint product, string folder, StringBuilder path, ref uint length);
    [DllImport("msi.dll")] private static extern uint MsiCloseHandle(uint handle);
}
