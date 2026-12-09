using System.Buffers.Binary;
using System.Reflection;
using System.Runtime.InteropServices;

namespace DataCommand;

public enum WinDivertLayer : byte
{
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4
}

public enum WinDivertEvent : byte
{
    NetworkPacket = 0,
    FlowEstablished = 1,
    FlowDeleted = 2,
    SocketBind = 3,
    SocketConnect = 4,
    SocketListen = 5,
    SocketAccept = 6,
    SocketClose = 7,
    ReflectOpen = 8,
    ReflectClose = 9
}

[Flags]
public enum WinDivertFlags : ulong
{
    None = 0,
    Sniff = 0x0001,
    Drop = 0x0002,
    RecvOnly = 0x0004,
    SendOnly = 0x0008,
    NoInstall = 0x0010,
    Fragments = 0x0020
}

public enum WinDivertShutdownHow : int
{
    Recv = 1,
    Send = 2,
    Both = 3
}

[StructLayout(LayoutKind.Sequential)]
public struct WINDIVERT_DATA_NETWORK
{
    public uint IfIdx;
    public uint SubIfIdx;
}

[StructLayout(LayoutKind.Sequential)]
public struct WINDIVERT_DATA_FLOW
{
    public ulong EndpointId;
    public ulong ParentEndpointId;
    public uint ProcessId;
    public uint LocalAddr0;
    public uint LocalAddr1;
    public uint LocalAddr2;
    public uint LocalAddr3;
    public uint RemoteAddr0;
    public uint RemoteAddr1;
    public uint RemoteAddr2;
    public uint RemoteAddr3;
    public ushort RawLocalPort;
    public ushort RawRemotePort;
    public byte Protocol;

    public ushort LocalPort => BinaryPrimitives.ReverseEndianness(RawLocalPort);
    public ushort RemotePort => BinaryPrimitives.ReverseEndianness(RawRemotePort);
}

[StructLayout(LayoutKind.Sequential)]
public struct WINDIVERT_DATA_SOCKET
{
    public ulong EndpointId;
    public ulong ParentEndpointId;
    public uint ProcessId;
    public uint LocalAddr0;
    public uint LocalAddr1;
    public uint LocalAddr2;
    public uint LocalAddr3;
    public uint RemoteAddr0;
    public uint RemoteAddr1;
    public uint RemoteAddr2;
    public uint RemoteAddr3;
    public ushort RawLocalPort;
    public ushort RawRemotePort;
    public byte Protocol;

    public ushort LocalPort => BinaryPrimitives.ReverseEndianness(RawLocalPort);
    public ushort RemotePort => BinaryPrimitives.ReverseEndianness(RawRemotePort);
}

[StructLayout(LayoutKind.Explicit, Size = 80)]
public struct WINDIVERT_ADDRESS
{
    [FieldOffset(0)]
    public long Timestamp;

    [FieldOffset(8)]
    private uint _bitfield;

    [FieldOffset(12)]
    public uint Reserved2;

    [FieldOffset(16)]
    public WINDIVERT_DATA_NETWORK Network;

    [FieldOffset(16)]
    public WINDIVERT_DATA_FLOW Flow;

    [FieldOffset(16)]
    public WINDIVERT_DATA_SOCKET Socket;

    public WinDivertLayer Layer => (WinDivertLayer)(_bitfield & 0xFF);
    public WinDivertEvent Event => (WinDivertEvent)((_bitfield >> 8) & 0xFF);
    public bool Sniffed => ((_bitfield >> 16) & 1) != 0;
    public bool Outbound => ((_bitfield >> 17) & 1) != 0;
    public bool Loopback => ((_bitfield >> 18) & 1) != 0;
    public bool Impostor => ((_bitfield >> 19) & 1) != 0;
    public bool IPv6 => ((_bitfield >> 20) & 1) != 0;
}

/// <summary>
/// P/Invoke bindings and embedded resource bootstrapper for WinDivert 2.2 (x64).
/// </summary>
public static class WinDivertNative
{
    public static readonly IntPtr InvalidHandle = new(-1);
    private static int _resolverRegistered;
    private static string? _resolvedDllPath;

    public static bool EnsureLoaded(out string statusMessage)
    {
        try
        {
            if (_resolvedDllPath != null && File.Exists(_resolvedDllPath))
            {
                statusMessage = $"WinDivert ready ({_resolvedDllPath})";
                return true;
            }

            // 1. Prefer binaries placed beside DataCommand.exe if present
            string baseDir = AppContext.BaseDirectory;
            string sideBySideDll = Path.Combine(baseDir, "WinDivert.dll");
            string sideBySideSys = Path.Combine(baseDir, "WinDivert64.sys");
            if (File.Exists(sideBySideDll) && File.Exists(sideBySideSys))
            {
                _resolvedDllPath = sideBySideDll;
            }
            else
            {
                // 2. Extract embedded WinDivert binaries to LocalAppData
                string extractDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "DataCommand", "native", "v2.2.2");
                Directory.CreateDirectory(extractDir);

                string dllOut = Path.Combine(extractDir, "WinDivert.dll");
                string sysOut = Path.Combine(extractDir, "WinDivert64.sys");

                bool extractedDll = ExtractResource("DataCommand.Native.WinDivert.dll", dllOut);
                bool extractedSys = ExtractResource("DataCommand.Native.WinDivert64.sys", sysOut);

                if ((!extractedDll && !File.Exists(dllOut)) || (!extractedSys && !File.Exists(sysOut)))
                {
                    statusMessage = "WinDivert driver not bundled (running in Firewall + Socket-Kill fallback mode).";
                    return false;
                }
                _resolvedDllPath = dllOut;
            }

            if (Interlocked.Exchange(ref _resolverRegistered, 1) == 0)
            {
                NativeLibrary.SetDllImportResolver(typeof(WinDivertNative).Assembly, (name, _, _) =>
                {
                    if (name.Equals("WinDivert.dll", StringComparison.OrdinalIgnoreCase) && _resolvedDllPath != null)
                    {
                        return NativeLibrary.Load(_resolvedDllPath);
                    }
                    return IntPtr.Zero;
                });
            }

            NativeLibrary.Load(_resolvedDllPath);
            statusMessage = "WinDivert 2.2 driver active (full packet shaping & quarantine)";
            return true;
        }
        catch (Exception ex)
        {
            statusMessage = $"WinDivert init failed ({ex.Message}) — using Firewall + Socket-Kill fallback";
            return false;
        }
    }

    private static bool ExtractResource(string resourceName, string targetPath)
    {
        var asm = Assembly.GetExecutingAssembly();
        using var stream = asm.GetManifestResourceStream(resourceName);
        if (stream == null) return false;

        try
        {
            if (File.Exists(targetPath) && new FileInfo(targetPath).Length == stream.Length)
                return true;

            using var fs = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.Read);
            stream.CopyTo(fs);
            return true;
        }
        catch
        {
            // File may already be in use by loaded driver
            return File.Exists(targetPath);
        }
    }

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertOpen", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        WinDivertLayer layer,
        short priority,
        WinDivertFlags flags);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertRecv", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecv(
        IntPtr handle,
        byte[]? pPacket,
        uint packetLen,
        out uint pRecvLen,
        ref WINDIVERT_ADDRESS pAddr);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertRecv", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecvNoPacket(
        IntPtr handle,
        IntPtr pPacket,
        uint packetLen,
        IntPtr pRecvLen,
        ref WINDIVERT_ADDRESS pAddr);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertSend", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSend(
        IntPtr handle,
        byte[] pPacket,
        uint packetLen,
        out uint pSendLen,
        ref WINDIVERT_ADDRESS pAddr);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertShutdown", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertShutdown(IntPtr handle, WinDivertShutdownHow how);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertClose", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(IntPtr handle);
}
