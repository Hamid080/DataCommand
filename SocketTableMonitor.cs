using System.Net;
using System.Runtime.InteropServices;

namespace DataCommand;

/// <summary>
/// Queries Windows IP Helper API (iphlpapi.dll) for active TCP/UDP sockets mapped to PIDs,
/// and immediately severs active TCP connections via SetTcpEntry (MIB_TCP_STATE_DELETE_TCB).
/// </summary>
public static class SocketTableMonitor
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const uint MIB_TCP_STATE_DELETE_TCB = 12;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public int dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public int dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public int dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public int dwOwningPid;
    }

    private static ushort NetworkPortToHost(uint rawPort)
    {
        ushort low = (ushort)(rawPort & 0xFFFF);
        return (ushort)((low >> 8) | ((low & 0xFF) << 8));
    }

    private static string TcpStateName(uint state) => state switch
    {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => state.ToString()
    };

    public static List<SocketConnectionInfo> GetAllSockets()
    {
        var list = new List<SocketConnectionInfo>(256);
        ReadTcp4(list, out _);
        ReadTcp6(list);
        ReadUdp4(list);
        ReadUdp6(list);
        return list;
    }

    /// <summary>
    /// Immediately kills all active IPv4 TCP connections belonging to the given PIDs using SetTcpEntry(DELETE_TCB).
    /// Returns the number of connections severed.
    /// </summary>
    public static int SeverTcpConnections(IReadOnlySet<int> pids)
    {
        if (pids.Count == 0) return 0;
        var list = new List<SocketConnectionInfo>(128);
        ReadTcp4(list, out var rawRows);
        int severed = 0;
        foreach (var row in rawRows)
        {
            if (!pids.Contains(row.dwOwningPid)) continue;
            // Skip LISTEN sockets (remoteAddr == 0 && remotePort == 0)
            if (row.dwState == 2 || row.dwRemoteAddr == 0) continue;

            var killRow = new MIB_TCPROW
            {
                dwState = MIB_TCP_STATE_DELETE_TCB,
                dwLocalAddr = row.dwLocalAddr,
                dwLocalPort = row.dwLocalPort,
                dwRemoteAddr = row.dwRemoteAddr,
                dwRemotePort = row.dwRemotePort
            };
            if (SetTcpEntry(ref killRow) == 0)
            {
                severed++;
            }
        }
        return severed;
    }

    private static void ReadTcp4(List<SocketConnectionInfo> results, out List<MIB_TCPROW_OWNER_PID> rawRows)
    {
        rawRows = [];
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return;

        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = IntPtr.Add(buf, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                rawRows.Add(row);
                results.Add(new SocketConnectionInfo(
                    row.dwOwningPid,
                    6,
                    new IPAddress(row.dwLocalAddr),
                    NetworkPortToHost(row.dwLocalPort),
                    new IPAddress(row.dwRemoteAddr),
                    NetworkPortToHost(row.dwRemotePort),
                    TcpStateName(row.dwState)));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static void ReadTcp6(List<SocketConnectionInfo> results)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return;

        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = IntPtr.Add(buf, 4);
            int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                results.Add(new SocketConnectionInfo(
                    row.dwOwningPid,
                    6,
                    new IPAddress(row.ucLocalAddr),
                    NetworkPortToHost(row.dwLocalPort),
                    new IPAddress(row.ucRemoteAddr),
                    NetworkPortToHost(row.dwRemotePort),
                    TcpStateName(row.dwState)));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static void ReadUdp4(List<SocketConnectionInfo> results)
    {
        int size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (size <= 0) return;

        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buf, ref size, true, AF_INET, UDP_TABLE_OWNER_PID, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = IntPtr.Add(buf, 4);
            int rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                results.Add(new SocketConnectionInfo(
                    row.dwOwningPid,
                    17,
                    new IPAddress(row.dwLocalAddr),
                    NetworkPortToHost(row.dwLocalPort),
                    IPAddress.Any,
                    0,
                    "UDP"));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static void ReadUdp6(List<SocketConnectionInfo> results)
    {
        int size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, true, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        if (size <= 0) return;

        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buf, ref size, true, AF_INET6, UDP_TABLE_OWNER_PID, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = IntPtr.Add(buf, 4);
            int rowSize = Marshal.SizeOf<MIB_UDP6ROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_UDP6ROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                results.Add(new SocketConnectionInfo(
                    row.dwOwningPid,
                    17,
                    new IPAddress(row.ucLocalAddr),
                    NetworkPortToHost(row.dwLocalPort),
                    IPAddress.IPv6Any,
                    0,
                    "UDP6"));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }
}
