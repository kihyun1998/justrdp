$source = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class WebAuthn {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public class Site { public int Version; public string Id; public string Name; public string Icon; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public class User {
        public int Version; public int IdLength; public IntPtr Id;
        public string Name; public string Icon; public string DisplayName;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public class Algorithm { public int Version; public string Type; public int Id; }

    [StructLayout(LayoutKind.Sequential)]
    public class Algorithms { public int Count; public IntPtr First; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public class ClientData { public int Version; public int Length; public IntPtr Json; public string Hash; }

    [StructLayout(LayoutKind.Explicit, Size = 192)]
    public class MakeOptions {
        [FieldOffset(0)] public int Version; [FieldOffset(4)] public int Timeout;
        [FieldOffset(64)] public IntPtr CancellationId;
    }

    [StructLayout(LayoutKind.Explicit, Size = 192)]
    public class GetOptions {
        [FieldOffset(0)] public int Version; [FieldOffset(4)] public int Timeout;
        [FieldOffset(72)] public IntPtr CancellationId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public class CredentialsOptions { public int Version; public string Site; public int Private; }

    [StructLayout(LayoutKind.Sequential)]
    public class AuthenticatorsOptions { public int Version; }

    const string Dll = "webauthn.dll";
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport(Dll)] public static extern int WebAuthNGetApiVersionNumber();
    [DllImport(Dll)] static extern int WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out int available);
    [DllImport(Dll)] static extern int WebAuthNGetCancellationId(out Guid id);
    [DllImport(Dll)] static extern int WebAuthNCancelCurrentOperation(ref Guid id);
    [DllImport(Dll)] static extern int WebAuthNAuthenticatorMakeCredential(IntPtr window, Site site, User user,
        Algorithms algorithms, ClientData clientData, MakeOptions options, out IntPtr attestation);
    [DllImport(Dll, CharSet = CharSet.Unicode)] static extern int WebAuthNAuthenticatorGetAssertion(IntPtr window,
        string site, ClientData clientData, GetOptions options, out IntPtr assertion);
    [DllImport(Dll)] static extern int WebAuthNGetPlatformCredentialList(CredentialsOptions options, out IntPtr list);
    [DllImport(Dll)] static extern int WebAuthNGetAuthenticatorList(AuthenticatorsOptions options, out IntPtr list);

    static IntPtr Copy(byte[] bytes) {
        IntPtr copy = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, copy, bytes.Length);
        return copy;
    }

    static IntPtr Copy(object value) {
        IntPtr copy = Marshal.AllocHGlobal(Marshal.SizeOf(value));
        Marshal.StructureToPtr(value, copy, false);
        return copy;
    }

    static string Hex(IntPtr record, int length, int pointer) {
        byte[] bytes = new byte[Marshal.ReadInt32(record, length)];
        if (bytes.Length > 0) Marshal.Copy(Marshal.ReadIntPtr(record, pointer), bytes, 0, bytes.Length);
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }

    static ClientData Client(string type) {
        byte[] json = Encoding.UTF8.GetBytes(
            "{\"type\":\"" + type + "\",\"challenge\":\"AAAA\",\"origin\":\"https://justrdp.example\"}");
        return new ClientData { Version = 1, Length = json.Length, Json = Copy(json), Hash = "SHA-256" };
    }

    public static string Platform() {
        int available;
        int result = WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out available);
        return result.ToString("x") + "," + available;
    }

    public static string Credentials() {
        IntPtr list;
        int result = WebAuthNGetPlatformCredentialList(
            new CredentialsOptions { Version = 1, Site = "justrdp.example" }, out list);
        if (result != 0) return result.ToString("x");
        IntPtr first = Marshal.ReadIntPtr(Marshal.ReadIntPtr(list, 8));
        return "0," + Marshal.ReadInt32(list) + "," + Hex(first, 4, 8);
    }

    public static string Authenticators() {
        IntPtr list;
        int result = WebAuthNGetAuthenticatorList(new AuthenticatorsOptions { Version = 1 }, out list);
        if (result != 0) return result.ToString("x");
        IntPtr first = Marshal.ReadIntPtr(Marshal.ReadIntPtr(list, 8));
        return "0," + Marshal.ReadInt32(list) + "," + Marshal.PtrToStringUni(Marshal.ReadIntPtr(first, 16));
    }

    public static string Register(string account, int cancelAfter) {
        Guid id;
        WebAuthNGetCancellationId(out id);
        int cancelled = -1;
        Thread cancel = new Thread(() => {
            Thread.Sleep(cancelAfter);
            cancelled = WebAuthNCancelCurrentOperation(ref id);
        });
        if (cancelAfter > 0) cancel.Start();
        IntPtr attestation;
        int result = WebAuthNAuthenticatorMakeCredential(
            GetForegroundWindow(),
            new Site { Version = 1, Id = "justrdp.example", Name = "Example Site" },
            new User { Version = 1, IdLength = 1, Id = Copy(new byte[] { 1 }), Name = account, DisplayName = "Some One" },
            new Algorithms { Count = 1, First = Copy(new Algorithm { Version = 1, Type = "public-key", Id = -7 }) },
            Client("webauthn.create"),
            new MakeOptions { Version = 3, Timeout = 20000, CancellationId = Copy(id.ToByteArray()) },
            out attestation);
        if (cancelAfter > 0) { cancel.Join(); return result.ToString("x") + "," + cancelled.ToString("x"); }
        if (result != 0) return result.ToString("x");
        return "0," + Hex(attestation, 16, 24) + "," + Hex(attestation, 80, 88);
    }

    public static string SignIn() {
        IntPtr assertion;
        int result = WebAuthNAuthenticatorGetAssertion(GetForegroundWindow(), "justrdp.example",
            Client("webauthn.get"), new GetOptions { Version = 4, Timeout = 20000 }, out assertion);
        if (result != 0) return result.ToString("x");
        return "0," + Hex(assertion, 4, 8) + "," + Hex(assertion, 16, 24) + "," + Hex(assertion, 36, 40);
    }
}
'@
Add-Type $source
function d {
    Set-Clipboard ('webauthn=' + (@(
        "version=$([WebAuthn]::WebAuthNGetApiVersionNumber())"
        "platform=$([WebAuthn]::Platform())"
        "credentials=$([WebAuthn]::Credentials())"
        "authenticators=$([WebAuthn]::Authenticators())"
        "register=$([WebAuthn]::Register('someone', 0))"
        "sign-in=$([WebAuthn]::SignIn())"
        "excluded=$([WebAuthn]::Register('excluded', 0))"
        "cancelled=$([WebAuthn]::Register('wait', 3000))"
    ) -join ';'))
}
