using System.Buffers.Binary;
using System.Text;
using StartupGuard.Core.ContextMenu;
using StartupGuard.Core.Native;

namespace StartupGuard.Tests;

public sealed class V107OptimizationAndRegressionTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "StartupGuard.slnx")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Cannot locate StartupGuard.slnx root directory.");
    }

    [Fact]
    public void V107_BuildAndPackagingContracts_RemoveWinRtSdkTrimSatellitesAndUseUltraCompression()
    {
        string root = FindRepoRoot();

        string props = File.ReadAllText(Path.Combine(root, "Directory.Build.props"));
        Assert.Contains("<TargetFramework>net10.0-windows</TargetFramework>", props);
        Assert.DoesNotContain("net10.0-windows10.", props);
        Assert.Contains("<SatelliteResourceLanguages>zh-Hans;en</SatelliteResourceLanguages>", props);
        Assert.Contains("<PublishDocumentationFile>false</PublishDocumentationFile>", props);
        Assert.DoesNotContain("<PublishTrimmed>true</PublishTrimmed>", props);

        string iss = File.ReadAllText(Path.Combine(root, "installer", "StartupGuard.iss"));
        Assert.Contains("Compression=lzma2/ultra64", iss);
        Assert.Contains("SolidCompression=yes", iss);

        string buildScript = File.ReadAllText(Path.Combine(root, "scripts", "build_release.ps1"));
        Assert.Contains("CompressionLevel]::SmallestSize", buildScript);
        Assert.Contains(".xml", buildScript);
    }

    [Fact]
    public void V107_ContextMenuEngine_UsesNativeRegistryInsteadOfWinRtPackageManager()
    {
        string root = FindRepoRoot();
        string engineSrc = File.ReadAllText(Path.Combine(root, "src", "StartupGuard.Core", "ContextMenu", "ContextMenuManagerEngine.cs"));
        Assert.DoesNotContain("Windows.Management.Deployment", engineSrc);
        Assert.DoesNotContain("new PackageManager()", engineSrc);

        Assert.Equal("Plain App Name", ContextMenuManagerEngine.ResolveAppxPriDisplayName("Pkg_1.0_x64__abc", "Pkg", "Plain App Name"));
        Assert.Equal(string.Empty, ContextMenuManagerEngine.ResolveAppxPriDisplayName("Pkg_1.0_x64__abc", "Pkg", ""));
        string unresolved = ContextMenuManagerEngine.ResolveAppxPriDisplayName("NonExistent.Pkg_1.0_x64__abc", "NonExistent.Pkg", "ms-resource:MissingKey");
        Assert.Equal(string.Empty, unresolved);

        var engine = new ContextMenuManagerEngine();
        var entries = engine.ScanWindows11ModernMenus(null);
        Assert.NotNull(entries);
    }

    [Fact]
    public void V107_NativeSecurityExtractor_StreamingPeCertReadWithoutReadAllBytes()
    {
        string root = FindRepoRoot();
        string extractorSrc = File.ReadAllText(Path.Combine(root, "src", "StartupGuard.Core", "Native", "NativeSecurityExtractor.cs"));
        int methodIdx = extractorSrc.IndexOf("TryExtractPeSecurityDirectoryCert(", StringComparison.Ordinal);
        Assert.True(methodIdx > 0);
        int nextMethodIdx = extractorSrc.IndexOf("ExtractEmbeddedX509Certificates(", methodIdx, StringComparison.Ordinal);
        Assert.True(nextMethodIdx > methodIdx);
        string peCertSection = extractorSrc[methodIdx..nextMethodIdx];
        Assert.DoesNotContain("File.ReadAllBytes", peCertSection);

        string tempDir = Path.Combine(Path.GetTempPath(), $"StartupGuardTests_Pe_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string unsignedPe = Path.Combine(tempDir, "unsigned.exe");
            File.WriteAllBytes(unsignedPe, BuildSyntheticPe(signerPayload: null));
            var unsignedRes = NativeSecurityExtractor.ExtractAuthenticodeSignerFast(unsignedPe);
            Assert.False(unsignedRes.HasSignature);
            Assert.Equal(string.Empty, unsignedRes.SignerSubject);

            string signedPe = Path.Combine(tempDir, "signed.exe");
            File.WriteAllBytes(signedPe, BuildSyntheticPe(Encoding.UTF8.GetBytes("CN=TestPublisherOrg, O=Test")));
            var signedRes = NativeSecurityExtractor.ExtractAuthenticodeSignerFast(signedPe);
            Assert.True(signedRes.HasSignature);
            Assert.Equal("TestPublisherOrg", signedRes.SignerSubject);
            Assert.Equal(40, signedRes.RootCertThumbprint.Length);

            if (OperatingSystem.IsWindows())
            {
                string kernel32 = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
                if (File.Exists(kernel32))
                {
                    var sysRes = NativeSecurityExtractor.ExtractAuthenticodeSignerFast(kernel32);
                    Assert.NotNull(sysRes.SignerSubject);
                }
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void V107_AppUiOptimizationContracts_LazyIconsRecyclingGuardAndLazyPageHydration()
    {
        string root = FindRepoRoot();

        string mainXaml = File.ReadAllText(Path.Combine(root, "src", "StartupGuard.App", "MainWindow.xaml"));
        Assert.DoesNotContain("VirtualizingPanel.VirtualizationMode=\"Standard\"", mainXaml);
        Assert.Contains("x:Name=\"ListViewStartup\"", mainXaml);
        Assert.Contains("x:Name=\"ListViewClassicMenu\"", mainXaml);
        Assert.Contains("x:Name=\"ListViewAuditCenter\"", mainXaml);
        Assert.Contains("VirtualizingPanel.VirtualizationMode=\"Recycling\"", mainXaml);

        string mainCs = File.ReadAllText(Path.Combine(root, "src", "StartupGuard.App", "MainWindow.xaml.cs"));
        Assert.Contains("ReferenceEquals(combo.DataContext, item)", mainCs);
        Assert.Contains("!combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin", mainCs);
        Assert.Contains("(DateTime.UtcNow - _lastRefreshUtc).TotalSeconds >= 30", mainCs);
        Assert.Contains("TrimIdleMemory(compactLoh: true)", mainCs);
        Assert.Contains("_contextMenuViewDirty", mainCs);

        string mgrCs = File.ReadAllText(Path.Combine(root, "src", "StartupGuard.App", "Services", "SystemStartupItemsManager.cs"));
        Assert.DoesNotContain("Parallel.ForEach", mgrCs);
        Assert.Contains("ExtractAuthenticodeSignerFast(cleanPath)", mgrCs);
        Assert.Contains("if (!_iconResolved)", mgrCs);

        string iconResolverCs = File.ReadAllText(Path.Combine(root, "src", "StartupGuard.App", "Services", "ProgramIconResolver.cs"));
        Assert.Contains("BitmapSizeOptions.FromWidthAndHeight(48, 48)", iconResolverCs);

        string navCs = File.ReadAllText(Path.Combine(root, "src", "StartupGuard.Core", "Native", "ShellNavigationHelper.cs"));
        Assert.DoesNotContain("!drive.IsReady || drive.DriveType != DriveType.Fixed", navCs);
        Assert.Contains("drive.DriveType != DriveType.Fixed || !drive.IsReady", navCs);
    }

    private static byte[] BuildSyntheticPe(byte[]? signerPayload)
    {
        int secOffset = signerPayload is { Length: > 0 } ? 512 : 0;
        uint certTotalLen = signerPayload is { Length: > 0 } ? (uint)(8 + signerPayload.Length) : 0u;
        int totalSize = signerPayload is { Length: > 0 } ? secOffset + (int)certTotalLen : 512;

        byte[] buf = new byte[totalSize];
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0, 2), 0x5A4D);
        int peOffset = 0x80;
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0x3C, 4), peOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(peOffset, 4), 0x00004550u);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(peOffset + 4, 2), 0x8664);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(peOffset + 6, 2), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(peOffset + 20, 2), 240);

        int optOffset = peOffset + 24;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(optOffset, 2), 0x020B);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(optOffset + 108, 4), 16);

        if (signerPayload is { Length: > 0 })
        {
            int dataDir4 = optOffset + 112 + 4 * 8;
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(dataDir4, 4), (uint)secOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(dataDir4 + 4, 4), certTotalLen);

            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(secOffset, 4), certTotalLen);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(secOffset + 4, 2), 0x0200);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(secOffset + 6, 2), 2);
            signerPayload.CopyTo(buf, secOffset + 8);
        }

        return buf;
    }
}
