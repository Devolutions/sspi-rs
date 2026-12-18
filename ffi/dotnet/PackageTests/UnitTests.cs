using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Devolutions.Sspi;

namespace PackageTests;

public class UnitTests
{
    private const uint NteInvalidParameter = 0x80090027;
    private const uint NteInternalError = 0x8009002D;

    private struct ResolverState
    {
        public int Calls;
        public bool ReceivedEndpointMapper;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe uint RejectConnection(void* userData, byte* destination, byte* urlBuf, uint* urlLen)
    {
        if (userData != null && destination != null && urlBuf != null && urlLen != null && *urlLen > 0)
        {
            ResolverState* state = (ResolverState*)userData;
            state->Calls++;
            state->ReceivedEndpointMapper = MemoryMarshal.CreateReadOnlySpanFromNullTerminated(destination)
                .SequenceEqual("tcp://hostname:135"u8);
        }

        return NteInvalidParameter;
    }

    [Fact]
    public unsafe void DpapiProtectSecretV2_PassesDestinationAndUserDataToResolver()
    {
        ResolverState state = default;
        byte* blob = (byte*)1;
        uint blobLen = uint.MaxValue;
        fixed (byte* secret = "test"u8)
        fixed (byte* sid = "S-1-5-18\0"u8)
        fixed (byte* server = "hostname\0"u8)
        fixed (byte* username = "user@example.test\0"u8)
        fixed (byte* password = "test\0"u8)
        fixed (byte* computer = "client\0"u8)
        fixed (byte* kdc = "https://127.0.0.1:1/kdc\0"u8)
        {
            uint status = Sspi.DpapiProtectSecretV2(secret, 4, sid, null, server, username, password, computer,
                &RejectConnection, &state, kdc, &blob, &blobLen);

            Assert.Equal(1, state.Calls);
            Assert.True(state.ReceivedEndpointMapper);
            Assert.Equal(NteInternalError, status);
            Assert.True(blob == null);
            Assert.Equal(0u, blobLen);
        }
    }

    // oracle: mutant invalid options succeed, return the wrong HRESULT or leave stale outputs in the caller's slots.
    [Fact]
    public void DpapiUnprotectSecretV2_NullResolver_ReturnsInvalidParameter()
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
                byte* secret = (byte*)1;
                uint secretLen = uint.MaxValue;
                uint returnCode = Sspi.DpapiUnprotectSecretV2(
                    pBlob,
                    (uint)blob.Length,
                    (byte*)serverUnmanaged,
                    (byte*)usernameUnmanaged,
                    (byte*)passwordUnmanaged,
                    (byte*)computerNameUnmanaged,
                    null,
                    null,
                    null,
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
