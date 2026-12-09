using System.Net;
using System.Runtime.InteropServices;

namespace ThreatX.Native;

public enum TcpConnState
{
    Closed = 1, Listen = 2, SynSent = 3, SynReceived = 4, Established = 5, FinWait1 = 6, FinWait2 = 7,
    CloseWait = 8, Closing = 9, LastAck = 10, TimeWait = 11, DeleteTcb = 12,
}

public readonly record struct TcpConnection(IPAddress LocalAddress, int LocalPort, IPAddress RemoteAddress, int RemotePort, TcpConnState State, int ProcessId);
public readonly record struct ArpEntry(IPAddress Address, string Mac, int InterfaceIndex, bool IsDynamic);

/// <summary>P/Invoke wrappers for iphlpapi.dll (the same data "netstat -ano" and "arp -a" show).</summary>
public static class IpHelper
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

    public static List<TcpConnection> GetTcpConnections()
    {
        var list = new List<TcpConnection>();
        ReadTcp(AF_INET, list);
        ReadTcp(AF_INET6, list);
        return list;
    }

    private static void ReadTcp(int af, List<TcpConnection> list)
    {
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            size += 4096;
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                var ret = GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
                if (ret == ERROR_INSUFFICIENT_BUFFER) continue;
                if (ret != 0) return;
                var count = Marshal.ReadInt32(buf);
                var row = buf + 4;
                if (af == AF_INET)
                {
                    // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (6 x DWORD)
                    for (var i = 0; i < count; i++, row += 24)
                    {
                        var state = Marshal.ReadInt32(row);
                        var la = new IPAddress((uint)Marshal.ReadInt32(row + 4));
                        var lp = Port(Marshal.ReadInt32(row + 8));
                        var ra = new IPAddress((uint)Marshal.ReadInt32(row + 12));
                        var rp = Port(Marshal.ReadInt32(row + 16));
                        var pid = Marshal.ReadInt32(row + 20);
                        list.Add(new TcpConnection(la, lp, ra, rp, (TcpConnState)state, pid));
                    }
                }
                else
                {
                    // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid
                    for (var i = 0; i < count; i++, row += 56)
                    {
                        var la = new IPAddress(ReadBytes(row, 16));
                        var lp = Port(Marshal.ReadInt32(row + 20));
                        var ra = new IPAddress(ReadBytes(row + 24, 16));
                        var rp = Port(Marshal.ReadInt32(row + 44));
                        var state = Marshal.ReadInt32(row + 48);
                        var pid = Marshal.ReadInt32(row + 52);
                        list.Add(new TcpConnection(la, lp, ra, rp, (TcpConnState)state, pid));
                    }
                }
                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
    }

    public static List<ArpEntry> GetArpTable()
    {
        var list = new List<ArpEntry>();
        var size = 0;
        GetIpNetTable(IntPtr.Zero, ref size, false);
        if (size == 0) return list;
        size += 1024;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetIpNetTable(buf, ref size, false) != 0) return list;
            var count = Marshal.ReadInt32(buf);
            var row = buf + 4;
            // MIB_IPNETROW: index, physAddrLen, physAddr[8], addr, type  (24 bytes)
            for (var i = 0; i < count; i++, row += 24)
            {
                var index = Marshal.ReadInt32(row);
                var len = Math.Min(8, Marshal.ReadInt32(row + 4));
                var mac = ReadBytes(row + 8, len);
                var addr = new IPAddress((uint)Marshal.ReadInt32(row + 16));
                var type = Marshal.ReadInt32(row + 20);
                if (type == 2 || len == 0) continue; // invalid
                list.Add(new ArpEntry(addr, FormatMac(mac), index, type == 3));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
        return list;
    }

    public static string FormatMac(ReadOnlySpan<byte> mac)
    {
        var parts = new string[mac.Length];
        for (var i = 0; i < mac.Length; i++) parts[i] = mac[i].ToString("X2");
        return string.Join("-", parts);
    }

    private static byte[] ReadBytes(IntPtr p, int n)
    {
        var b = new byte[n];
        Marshal.Copy(p, b, 0, n);
        return b;
    }

    /// <summary>Ports are stored in network byte order in the low 16 bits.</summary>
    private static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);
}
