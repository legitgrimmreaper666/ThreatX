using System.IO.MemoryMappedFiles;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ThreatX.Intel;

/// <summary>
/// Minimal, dependency-free reader for MaxMind DB (.mmdb) files — the format used by
/// MaxMind GeoLite2 and DB-IP Lite. Spec: https://maxmind.github.io/MaxMind-DB/
/// The file is memory-mapped, so even a 100 MB city database costs little RAM.
/// </summary>
public sealed unsafe class MmdbReader : IDisposable
{
    private static readonly byte[] MetadataMarker = { 0xAB, 0xCD, 0xEF, (byte)'M', (byte)'a', (byte)'x', (byte)'M', (byte)'i', (byte)'n', (byte)'d', (byte)'.', (byte)'c', (byte)'o', (byte)'m' };

    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _view;
    private readonly byte* _p;
    private readonly long _length;
    private readonly long _treeSize;
    private readonly long _dataStart;
    private readonly uint _ipv4Start;
    private bool _disposed;

    public uint NodeCount { get; }
    public int RecordSize { get; }
    public int IpVersion { get; }
    public string DatabaseType { get; }
    public DateTime BuildDate { get; }
    public Dictionary<string, object?> Metadata { get; }

    public MmdbReader(string path)
    {
        _length = new FileInfo(path).Length;
        _mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, 0, MemoryMappedFileAccess.Read);
        _view = _mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);
        byte* ptr = null;
        _view.SafeMemoryMappedViewHandle.AcquirePointer(ref ptr);
        _p = ptr + _view.PointerOffset;

        var markerAt = FindMetadataMarker();
        if (markerAt < 0) throw new InvalidDataException("Not a MaxMind DB file (metadata marker not found)");
        var metaStart = markerAt + MetadataMarker.Length;
        long off = metaStart;
        Metadata = Decode(ref off, metaStart) as Dictionary<string, object?> ?? throw new InvalidDataException("Bad metadata");

        NodeCount = Convert.ToUInt32(Metadata["node_count"]);
        RecordSize = Convert.ToInt32(Metadata["record_size"]);
        IpVersion = Convert.ToInt32(Metadata["ip_version"]);
        DatabaseType = Metadata.TryGetValue("database_type", out var dt) ? dt?.ToString() ?? "" : "";
        BuildDate = Metadata.TryGetValue("build_epoch", out var be) && be is not null
            ? DateTimeOffset.FromUnixTimeSeconds(Convert.ToInt64(be)).UtcDateTime : DateTime.MinValue;
        if (RecordSize is not (24 or 28 or 32)) throw new InvalidDataException($"Unsupported record size {RecordSize}");

        _treeSize = (long)RecordSize * 2 / 8 * NodeCount;
        _dataStart = _treeSize + 16;

        uint node = 0;
        if (IpVersion == 6)
        {
            for (var i = 0; i < 96 && node < NodeCount; i++) node = ReadRecord(node, 0);
        }
        _ipv4Start = node;
    }

    private long FindMetadataMarker()
    {
        var searchStart = Math.Max(0, _length - 128 * 1024);
        for (var i = _length - MetadataMarker.Length; i >= searchStart; i--)
        {
            var match = true;
            for (var j = 0; j < MetadataMarker.Length; j++)
            {
                if (_p[i + j] != MetadataMarker[j]) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
    }

    /// <summary>Returns the data record for an IP, or null when the IP is not in the database.</summary>
    public Dictionary<string, object?>? Lookup(IPAddress ip)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var bytes = ip.GetAddressBytes();
        uint node;
        if (bytes.Length == 4)
        {
            node = IpVersion == 6 ? _ipv4Start : 0u;
        }
        else
        {
            if (IpVersion == 4) return null;
            node = 0;
        }

        var bitCount = bytes.Length * 8;
        for (var i = 0; i < bitCount && node < NodeCount; i++)
        {
            var bit = (bytes[i >> 3] >> (7 - (i & 7))) & 1;
            node = ReadRecord(node, bit);
        }
        if (node <= NodeCount) return null; // == NodeCount means "no data"
        long offset = _treeSize + (node - NodeCount); // = dataStart + (record - nodeCount - 16)
        if (offset >= _length) throw new InvalidDataException("Corrupt search tree");
        return Decode(ref offset, _dataStart) as Dictionary<string, object?>;
    }

    private uint ReadRecord(uint node, int bit)
    {
        byte* b;
        switch (RecordSize)
        {
            case 24:
                b = _p + (long)node * 6 + bit * 3;
                return (uint)(b[0] << 16 | b[1] << 8 | b[2]);
            case 28:
                b = _p + (long)node * 7;
                return bit == 0
                    ? (uint)((b[3] & 0xF0) << 20 | b[0] << 16 | b[1] << 8 | b[2])
                    : (uint)((b[3] & 0x0F) << 24 | b[4] << 16 | b[5] << 8 | b[6]);
            default:
                b = _p + (long)node * 8 + bit * 4;
                return (uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3];
        }
    }

    private object? Decode(ref long off, long pointerBase)
    {
        var ctrl = _p[off++];
        var type = ctrl >> 5;

        if (type == 1) // pointer
        {
            var ss = (ctrl >> 3) & 3;
            var vvv = (uint)(ctrl & 7);
            long ptr;
            switch (ss)
            {
                case 0: ptr = (vvv << 8) | _p[off]; off += 1; break;
                case 1: ptr = ((vvv << 16) | (uint)_p[off] << 8 | _p[off + 1]) + 2048; off += 2; break;
                case 2: ptr = ((vvv << 24) | (uint)_p[off] << 16 | (uint)_p[off + 1] << 8 | _p[off + 2]) + 526336; off += 3; break;
                default: ptr = (uint)_p[off] << 24 | (uint)_p[off + 1] << 16 | (uint)_p[off + 2] << 8 | _p[off + 3]; off += 4; break;
            }
            long target = pointerBase + ptr;
            return Decode(ref target, pointerBase);
        }

        if (type == 0) type = 7 + _p[off++]; // extended type

        long size = ctrl & 0x1F;
        if (size == 29) size = 29 + _p[off++];
        else if (size == 30) { size = 285 + (_p[off] << 8 | _p[off + 1]); off += 2; }
        else if (size == 31) { size = 65821 + (_p[off] << 16 | _p[off + 1] << 8 | _p[off + 2]); off += 3; }

        switch (type)
        {
            case 2: // UTF-8 string
            {
                var s = Encoding.UTF8.GetString(_p + off, (int)size);
                off += size;
                return s;
            }
            case 3: // double
            {
                var v = BitConverter.Int64BitsToDouble((long)ReadUnsigned(off, 8));
                off += 8;
                return v;
            }
            case 4: // bytes
            {
                var arr = new byte[size];
                for (var i = 0; i < size; i++) arr[i] = _p[off + i];
                off += size;
                return arr;
            }
            case 5: // uint16
            case 6: // uint32
            case 9: // uint64
            {
                var v = ReadUnsigned(off, (int)size);
                off += size;
                return type == 9 ? v : (object)(long)v;
            }
            case 10: // uint128 — not needed for geo data; return as hex string
            {
                var sb = new StringBuilder();
                for (var i = 0; i < size; i++) sb.Append(_p[off + i].ToString("x2"));
                off += size;
                return sb.ToString();
            }
            case 7: // map
            {
                var map = new Dictionary<string, object?>((int)size);
                for (var i = 0; i < size; i++)
                {
                    var key = Decode(ref off, pointerBase)?.ToString() ?? "";
                    map[key] = Decode(ref off, pointerBase);
                }
                return map;
            }
            case 8: // int32
            {
                var v = (uint)ReadUnsigned(off, (int)size);
                off += size;
                return (long)(int)v;
            }
            case 11: // array
            {
                var list = new List<object?>((int)size);
                for (var i = 0; i < size; i++) list.Add(Decode(ref off, pointerBase));
                return list;
            }
            case 14: // boolean (value stored in size)
                return size != 0;
            case 15: // float
            {
                var bits = (int)ReadUnsigned(off, 4);
                off += 4;
                return (double)BitConverter.Int32BitsToSingle(bits);
            }
            default: // 12 container / 13 end marker
                off += size;
                return null;
        }
    }

    private ulong ReadUnsigned(long off, int size)
    {
        ulong v = 0;
        for (var i = 0; i < size; i++) v = (v << 8) | _p[off + i];
        return v;
    }

    /// <summary>Walks a path like "country", "names", "en" through nested maps/arrays.</summary>
    public static object? Get(Dictionary<string, object?>? rec, params object[] path)
    {
        object? cur = rec;
        foreach (var key in path)
        {
            cur = (cur, key) switch
            {
                (Dictionary<string, object?> m, string k) => m.TryGetValue(k, out var v) ? v : null,
                (List<object?> l, int i) => i < l.Count ? l[i] : null,
                _ => null,
            };
            if (cur is null) return null;
        }
        return cur;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _view.SafeMemoryMappedViewHandle.ReleasePointer();
        _view.Dispose();
        _mmf.Dispose();
    }
}
