using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Cimian.CLI.Cimipkg.Models;
using Cimian.CLI.Cimipkg.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Cimian.Cimipkg.Tests;

/// <summary>
/// A .pkg signature is made with the signing certificate's private key over the content hash
/// and the whole build-info.yaml ahead of the signature block.
/// </summary>
public sealed class PackageSignatureTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"cimipkg_sig_{Guid.NewGuid():N}");
    private readonly List<X509Certificate2> _installed = new();

    public PackageSignatureTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        foreach (var certificate in _installed)
        {
            using (var rsa = certificate.GetRSAPrivateKey())
            {
                (rsa as RSACng)?.Key.Delete();
            }
            using (var ecdsa = certificate.GetECDsaPrivateKey())
            {
                (ecdsa as ECDsaCng)?.Key.Delete();
            }
            store.Remove(certificate);
            certificate.Dispose();
        }
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private X509Certificate2 Install(bool ecdsa, bool withKey = true)
    {
        using var rsaKey = RSA.Create(2048);
        using var ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = $"CN=cimipkg signing test {Guid.NewGuid():N}";
        var request = ecdsa
            ? new CertificateRequest(name, ecKey, HashAlgorithmName.SHA256)
            : new CertificateRequest(name, rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.3") }, critical: false));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        var certificate = withKey
            ? Persist(created.Export(X509ContentType.Pfx, "t"))
            : X509CertificateLoader.LoadCertificate(created.RawData);

        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(certificate);
        _installed.Add(certificate);
        return certificate;
    }

    private static X509Certificate2 Persist(byte[] pfx)
    {
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, "t",
                X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
        }
        catch (CryptographicException)
        {
            // A network logon (a build over SSH) cannot persist a user key.
            return X509CertificateLoader.LoadPkcs12(pfx, "t",
                X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
        }
    }

    private static PackageBuilder Builder()
    {
        var codeSigner = new CodeSigner(NullLogger<CodeSigner>.Instance);
        return new PackageBuilder(NullLogger<PackageBuilder>.Instance,
            new ScriptProcessor(NullLogger<ScriptProcessor>.Instance),
            new ChocolateyGenerator(NullLogger<ChocolateyGenerator>.Instance, new ScriptProcessor(NullLogger<ScriptProcessor>.Instance)),
            codeSigner,
            new ZipArchiveHelper(NullLogger<ZipArchiveHelper>.Instance));
    }

    private string Build(string? thumbprint)
    {
        var project = Path.Combine(_dir, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(project, "payload", "nested"));
        File.WriteAllText(Path.Combine(project, "payload", "app.txt"), "app");
        File.WriteAllText(Path.Combine(project, "payload", "nested", "build-info.yaml"), "nested: true\n");
        File.WriteAllText(Path.Combine(project, "build-info.yaml"), """
            product:
              name: SignedExample
              version: 2026.01.02
              identifier: com.example.signed
              description: |
                Two lines
                signature: not the block
            install_location: C:\Example
            """);

        return Builder().Build(project, new PackageBuildOptions { BuildPkg = true, SigningThumbprint = thumbprint });
    }

    private static string BuildInfoText(string package)
    {
        using var archive = ZipFile.OpenRead(package);
        using var reader = new StreamReader(archive.GetEntry("build-info.yaml")!.Open(), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static void AssertSigned(string package, X509Certificate2 certificate, string algorithm)
    {
        var text = BuildInfoText(package);
        var block = text.LastIndexOf("\nsignature:", StringComparison.Ordinal) + 1;
        var info = new DeserializerBuilder()
            .WithNamingConvention(UnderscoredNamingConvention.Instance)
            .IgnoreUnmatchedProperties()
            .Build()
            .Deserialize<BuildInfo>(text);
        var signature = info.Signature!;

        Assert.Equal(algorithm, signature.SignatureAlgorithm);
        Assert.Equal(certificate.RawData, Convert.FromBase64String(signature.SignerCertificate!));
        Assert.Equal(certificate.Thumbprint, signature.Certificate.Thumbprint);
        Assert.NotEmpty(signature.SignedHash);

        var contentHash = new ZipArchiveHelper(NullLogger<ZipArchiveHelper>.Instance).CalculateContentHash(package);
        Assert.Equal(contentHash, signature.ContentHash);

        var message = Encoding.UTF8.GetBytes(
            "cimian-pkg-signature-v2\n" +
            $"algorithm:{algorithm}\n" +
            $"content_hash:{contentHash}\n" +
            $"build_info_sha256:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text[..block]))).ToLowerInvariant()}\n");
        var bytes = Convert.FromBase64String(signature.Signature!);

        using var rsa = certificate.GetRSAPublicKey();
        using var ecdsa = certificate.GetECDsaPublicKey();
        Assert.True(rsa != null
            ? rsa.VerifyData(message, bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : ecdsa!.VerifyData(message, bytes, HashAlgorithmName.SHA256));
    }

    [Theory]
    [InlineData(false, "RSA-SHA256")]
    [InlineData(true, "ECDSA-SHA256")]
    public void Build_SignsWithThePrivateKey(bool ecdsa, string algorithm)
    {
        var certificate = Install(ecdsa);

        AssertSigned(Build(certificate.Thumbprint), certificate, algorithm);
    }

    [Fact]
    public void Resign_ReplacesTheSignature()
    {
        var first = Install(ecdsa: false);
        var second = Install(ecdsa: true);
        var package = Build(first.Thumbprint);

        Builder().ResignPackage(package, second.Subject, second.Thumbprint);

        // The first build recorded its thumbprint in build-info.yaml; the command line wins.
        AssertSigned(package, second, "ECDSA-SHA256");
    }

    [Fact]
    public void Build_FailsWhenTheCertificateHasNoPrivateKey()
    {
        var certificate = Install(ecdsa: false, withKey: false);

        Assert.Throws<InvalidOperationException>(() => Build(certificate.Thumbprint));
    }

    [Fact]
    public void Build_FailsWhenTheCertificateIsMissing() =>
        Assert.Throws<InvalidOperationException>(() => Build(new string('0', 40)));

    [Fact]
    public void Build_WithoutACertificateIsUnsigned() =>
        Assert.DoesNotContain("signer_certificate", BuildInfoText(Build(thumbprint: null)));

    [Fact]
    public void DirectoryHash_CoversANestedBuildInfo()
    {
        var root = Path.Combine(_dir, "hash");
        Directory.CreateDirectory(Path.Combine(root, "payload"));
        File.WriteAllText(Path.Combine(root, "build-info.yaml"), "root");
        var before = CodeSigner.CalculateDirectoryHash(root);

        File.WriteAllText(Path.Combine(root, "build-info.yaml"), "root changed");
        Assert.Equal(before, CodeSigner.CalculateDirectoryHash(root));

        File.WriteAllText(Path.Combine(root, "payload", "build-info.yaml"), "smuggled");
        Assert.NotEqual(before, CodeSigner.CalculateDirectoryHash(root));
    }
}
