using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Devolutions.Sspi;

namespace PackageTests;

public class UnitTests
{
    private const uint NteInvalidParameter = 0x80090027;
    private const uint NteBufferTooSmall = 0x80090028;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe uint ResolveDirectTcp(void* userData, byte* destination, byte* urlBuf, uint* urlLen)
    {
        ReadOnlySpan<byte> dest = MemoryMarshal.CreateReadOnlySpanFromNullTerminated(destination);
        uint required = (uint)dest.Length;
        uint capacity = *urlLen;
        *urlLen = required;

        if (capacity < required)
        {
            return NteBufferTooSmall;
        }

        dest.CopyTo(new Span<byte>(urlBuf, dest.Length));
        return 0;
    }

    [Fact]
    public void DpapiUnprotectSecret_Calling_ReturnsResultValue()
    {
        unsafe
        {
            byte[] blob = "some encrypted stuff, a terrible secret"u8.ToArray();

            IntPtr serverUnmanaged = Marshal.StringToCoTaskMemUTF8("hostname");
            IntPtr usernameUnmanaged = Marshal.StringToCoTaskMemUTF8("user");
            IntPtr passwordUnmanaged = Marshal.StringToCoTaskMemUTF8("password");
            IntPtr computerNameUnmanaged = Marshal.StringToCoTaskMemUTF8(Environment.MachineName);

            fixed (byte* pBlob = blob)
            {
                byte* secret;
                uint secretLen;
                uint returnCode = Sspi.DpapiUnprotectSecret(
                    pBlob,
                    (uint)blob.Length,
                    (byte*)serverUnmanaged,
                    (byte*)usernameUnmanaged,
                    (byte*)passwordUnmanaged,
                    (byte*)computerNameUnmanaged,
                    &ResolveDirectTcp,
                    null,
                    null,
                    0,
                    &secret,
                    &secretLen);

                Marshal.ZeroFreeCoTaskMemUTF8(serverUnmanaged);
                Marshal.ZeroFreeCoTaskMemUTF8(usernameUnmanaged);
                Marshal.ZeroFreeCoTaskMemUTF8(passwordUnmanaged);
                Marshal.ZeroFreeCoTaskMemUTF8(computerNameUnmanaged);

                Assert.True(returnCode is 0 or >= 0x8000000 and < 0x90000000);
            }
        }
    }

    // oracle: mutant invalid options succeed, return the wrong HRESULT or leave stale outputs in the caller's slots.
    [Theory]
    [InlineData(false, 0u, null)]
    [InlineData(true, 3u, null)]
    [InlineData(true, 2u, "https://gateway.example.test/kdc")]
    public void DpapiUnprotectSecret_InvalidOptions_ClearOutputs(bool hasResolver, uint authentication, string? kdcUrl)
    {
        unsafe
        {
            byte[] blob = "some encrypted stuff, a terrible secret"u8.ToArray();

            IntPtr serverUnmanaged = Marshal.StringToCoTaskMemUTF8("hostname");
            IntPtr usernameUnmanaged = Marshal.StringToCoTaskMemUTF8("user");
            IntPtr passwordUnmanaged = Marshal.StringToCoTaskMemUTF8("password");
            IntPtr computerNameUnmanaged = Marshal.StringToCoTaskMemUTF8(Environment.MachineName);

            fixed (byte* pBlob = blob)
            fixed (byte* kdc = kdcUrl == null ? null : System.Text.Encoding.UTF8.GetBytes(kdcUrl + '\0'))
            {
                byte* secret = (byte*)1;
                uint secretLen = uint.MaxValue;
                uint returnCode = Sspi.DpapiUnprotectSecret(
                    pBlob,
                    (uint)blob.Length,
                    (byte*)serverUnmanaged,
                    (byte*)usernameUnmanaged,
                    (byte*)passwordUnmanaged,
                    (byte*)computerNameUnmanaged,
                    hasResolver ? &ResolveDirectTcp : null,
                    null,
                    kdc,
                    authentication,
                    &secret,
                    &secretLen);

                Marshal.ZeroFreeCoTaskMemUTF8(serverUnmanaged);
                Marshal.ZeroFreeCoTaskMemUTF8(usernameUnmanaged);
                Marshal.ZeroFreeCoTaskMemUTF8(passwordUnmanaged);
                Marshal.ZeroFreeCoTaskMemUTF8(computerNameUnmanaged);

                Assert.Equal(NteInvalidParameter, returnCode);
                Assert.True(secret == null);
                Assert.Equal(0u, secretLen);
            }
        }
    }

    [Fact]
    public void SspiInitSecurityInterface_Calling_HasPlausibleVersion()
    {
        unsafe
        {
            SecurityFunctionTableW* sspiTablePtr = Sspi.InitSecurityInterfaceW();

            SecurityFunctionTableW sspiTable = *sspiTablePtr;

            Assert.InRange<uint>(sspiTable.dwVersion, 0, 1000);
        }
    }
}
