using System;
using System.Collections.Generic;
using System.IO;
using Cimian.CLI.Cimipkg.Models;
using Cimian.CLI.Cimipkg.Services;
using Cimian.CLI.Cimipkg.Services.Msi;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using YamlDotNet.Serialization;

namespace Cimian.Tests.Cimipkg;

/// <summary>
/// MSI SQL has no escape for a quote inside a literal, so text from a project has
/// to be bound as a parameter.
/// </summary>
public class ApostropheTests
{
    [Fact]
    public void Build_KeepsApostrophesInTextAndFileNames()
    {
        const string description = "Shows the computer's friendly name";
        var project = Path.Combine(Path.GetTempPath(), $"cimipkg-apostrophe-{Guid.NewGuid():N}");
        try
        {
            var folder = Path.Combine(project, "payload", "user's files");
            Directory.CreateDirectory(folder);
            File.WriteAllText(Path.Combine(folder, "reader's notes.txt"), "x");
            var info = new BuildInfo { InstallLocation = @"C:\Program Files\Vendor's Tool" };
            info.Product.Name = "Tool's Name";
            info.Product.Developer = "O'Brien";
            info.Product.Version = "2026.12.24.1200";
            info.Product.Identifier = "test.cimipkg.apostrophe";
            info.Product.Description = description;
            var builder = new MsiBuilder(
                NullLogger.Instance,
                new CodeSigner(NullLogger<CodeSigner>.Instance),
                new ScriptProcessor(NullLogger<ScriptProcessor>.Instance),
                new SerializerBuilder().Build());

            var msi = builder.Build(info, project, info.Product.Version, hasPayloadFiles: true, new Dictionary<string, string>());

            using var db = MsiDatabase.Open(msi, MsiOpenMode.ReadOnly);
            Assert.Equal(description, db.ExecuteScalar("SELECT `Value` FROM `Property` WHERE `Property`='ARPCOMMENTS'"));
            Assert.Equal("Tool's Name", db.ExecuteScalar("SELECT `Value` FROM `Property` WHERE `Property`='ProductName'"));
            Assert.Equal("O'Brien", db.ExecuteScalar("SELECT `Value` FROM `Property` WHERE `Property`='Manufacturer'"));
            using var view = db.OpenView("SELECT `FileName` FROM `File`");
            view.Execute();
            using var record = view.Fetch();
            Assert.EndsWith("reader's notes.txt", record!.GetString(1));
        }
        finally
        {
            try { Directory.Delete(project, recursive: true); } catch { /* best effort */ }
        }
    }
}
