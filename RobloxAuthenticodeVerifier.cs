using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RobloxIntegrityChecker;

internal enum RobloxAuthenticodeStatus
{
    ValidRobloxPublisher,
    PublisherMismatch,
    InvalidSignature,
    NoSignature,
    VerificationUnavailable
}

internal sealed record RobloxAuthenticodeResult(
    RobloxAuthenticodeStatus Status,
    string Publisher,
    string Detail);

public static class RobloxAuthenticodeVerifier
{
    private static readonly Guid AuthenticodePolicy =
        new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    public static bool IsRobloxPublisherSubject(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
            return false;

        return subject.Split(',')
            .Select(part => part.Trim())
            .Any(part =>
                part.Equals("O=Roblox Corporation", StringComparison.OrdinalIgnoreCase) ||
                part.Equals("CN=Roblox Corporation", StringComparison.OrdinalIgnoreCase));
    }

    internal static RobloxAuthenticodeResult Verify(string path)
    {
        if (!OperatingSystem.IsWindows())
            return new(RobloxAuthenticodeStatus.VerificationUnavailable, "", "Windows Authenticode verification is only available on Windows.");

        X509Certificate certificate;
        try
        {
            certificate = X509Certificate2.CreateFromSignedFile(path);
        }
        catch (CryptographicException)
        {
            return new(RobloxAuthenticodeStatus.NoSignature, "", "No readable embedded Authenticode signer certificate was found.");
        }
        catch (IOException ex)
        {
            return new(RobloxAuthenticodeStatus.VerificationUnavailable, "", ex.GetType().Name);
        }

        using (certificate)
        {
            string publisher = certificate.Subject;
            uint trustResult = VerifyWindowsTrust(path);
            if (trustResult != 0)
                return new(RobloxAuthenticodeStatus.InvalidSignature, publisher, $"WinVerifyTrust returned 0x{trustResult:X8}.");

            if (!IsRobloxPublisherSubject(publisher))
                return new(RobloxAuthenticodeStatus.PublisherMismatch, publisher, "The trusted signer subject does not identify Roblox Corporation.");

            return new(RobloxAuthenticodeStatus.ValidRobloxPublisher, publisher, "Windows accepted the Authenticode signature and the signer subject matched Roblox Corporation.");
        }
    }

    private static uint VerifyWindowsTrust(string path)
    {
        var fileInfo = new WinTrustFileInfo(path);
        IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        IntPtr dataPtr = IntPtr.Zero;

        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            var data = new WinTrustData(fileInfoPtr);
            dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            Marshal.StructureToPtr(data, dataPtr, false);
            return WinVerifyTrust(IntPtr.Zero, AuthenticodePolicy, dataPtr);
        }
        finally
        {
            if (dataPtr != IntPtr.Zero)
                Marshal.FreeHGlobal(dataPtr);
            Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
            Marshal.FreeCoTaskMem(fileInfo.FilePath);
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
    private static extern uint WinVerifyTrust(
        IntPtr hwnd,
        [MarshalAs(UnmanagedType.LPStruct)] Guid actionId,
        IntPtr trustData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint StructSize;
        public IntPtr FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;

        public WinTrustFileInfo(string path)
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>();
            FilePath = Marshal.StringToCoTaskMemUni(path);
            FileHandle = IntPtr.Zero;
            KnownSubject = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;

        public WinTrustData(IntPtr fileInfo)
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustData>();
            PolicyCallbackData = IntPtr.Zero;
            SipClientData = IntPtr.Zero;
            UiChoice = 2; // WTD_UI_NONE
            RevocationChecks = 0; // WTD_REVOKE_NONE
            UnionChoice = 1; // WTD_CHOICE_FILE
            FileInfo = fileInfo;
            StateAction = 0; // WTD_STATEACTION_IGNORE
            StateData = IntPtr.Zero;
            UrlReference = IntPtr.Zero;
            ProviderFlags = 0x00000010; // WTD_REVOCATION_CHECK_NONE
            UiContext = 0;
            SignatureSettings = IntPtr.Zero;
        }
    }
}
