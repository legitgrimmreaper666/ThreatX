using System.Runtime.InteropServices;
using System.Text;

namespace ThreatX.Native;

/// <summary>
/// Minimal P/Invoke wrapper for Npcap (https://npcap.com). Npcap installs wpcap.dll in
/// C:\Windows\System32\Npcap. If Npcap is not installed, <see cref="IsAvailable"/> is false and
/// ThreatX simply skips packet-level checks.
/// </summary>
/// <summary>Callback for each captured frame: captured bytes and original frame length.</summary>
public delegate void PacketHandler(ReadOnlySpan<byte> data, int frameLength);

public static class Pcap
{
    public sealed record Device(string Name, string Description);

    [StructLayout(LayoutKind.Sequential)]
    private struct PcapIf
    {
        public IntPtr Next;
        public IntPtr Name;
        public IntPtr Description;
        public IntPtr Addresses;
        public uint Flags;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectory(string lpPathName);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern int pcap_findalldevs(ref IntPtr alldevs, StringBuilder errbuf);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern void pcap_freealldevs(IntPtr alldevs);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern IntPtr pcap_open_live(string device, int snaplen, int promisc, int toMs, StringBuilder errbuf);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int pcap_next_ex(IntPtr p, ref IntPtr pktHeader, ref IntPtr pktData);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern void pcap_close(IntPtr p);

    private static bool? _available;

    public static bool IsAvailable
    {
        get
        {
            if (_available is not null) return _available.Value;
            try
            {
                var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap");
                if (!File.Exists(Path.Combine(dir, "wpcap.dll"))) return (_available = false).Value;
                SetDllDirectory(dir);
                _available = NativeLibrary.TryLoad(Path.Combine(dir, "wpcap.dll"), out _);
            }
            catch { _available = false; }
            return _available.Value;
        }
    }

    public static List<Device> ListDevices()
    {
        var list = new List<Device>();
        if (!IsAvailable) return list;
        var err = new StringBuilder(256);
        var all = IntPtr.Zero;
        if (pcap_findalldevs(ref all, err) != 0) throw new InvalidOperationException("pcap_findalldevs: " + err);
        try
        {
            for (var p = all; p != IntPtr.Zero;)
            {
                var d = Marshal.PtrToStructure<PcapIf>(p);
                list.Add(new Device(Marshal.PtrToStringAnsi(d.Name) ?? "", Marshal.PtrToStringAnsi(d.Description) ?? ""));
                p = d.Next;
            }
        }
        finally
        {
            pcap_freealldevs(all);
        }
        return list;
    }

    /// <summary>
    /// Captures on one device until <paramref name="ct"/> is cancelled. Calls <paramref name="onPacket"/> with the
    /// captured bytes (first <paramref name="snapLen"/> bytes of each frame) and the original frame length.
    /// Runs on the calling thread — start it on a dedicated thread.
    /// </summary>
    public static void Capture(string device, int snapLen, PacketHandler onPacket, CancellationToken ct)
    {
        var err = new StringBuilder(256);
        var handle = pcap_open_live(device, snapLen, 0, 500, err);
        if (handle == IntPtr.Zero) throw new InvalidOperationException("pcap_open_live: " + err);
        try
        {
            var hdr = IntPtr.Zero;
            var data = IntPtr.Zero;
            var buffer = new byte[snapLen];
            while (!ct.IsCancellationRequested)
            {
                var r = pcap_next_ex(handle, ref hdr, ref data);
                if (r == 0) continue;     // timeout
                if (r < 0) break;         // error / adapter gone
                // pcap_pkthdr on Windows: { long tv_sec; long tv_usec; } (32-bit longs) + caplen + len
                var caplen = Math.Min(Marshal.ReadInt32(hdr, 8), snapLen);
                var len = Marshal.ReadInt32(hdr, 12);
                Marshal.Copy(data, buffer, 0, caplen);
                onPacket(buffer.AsSpan(0, caplen), len);
            }
        }
        finally
        {
            pcap_close(handle);
        }
    }
}
