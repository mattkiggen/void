using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using VoidDns.Blocklists;

namespace VoidDns.Storage;

/// <summary>
/// The compressed form of a parsed blocklist: gzip over a "VBL1" magic, big-endian exact and suffix
/// counts, then one newline-terminated domain per entry.
/// </summary>
internal static class DomainBlob
{
    private const int HeaderSize = 12;

    private static ReadOnlySpan<byte> Magic => "VBL1"u8;

    public static byte[] Encode(ParsedList list)
    {
        using var output = new MemoryStream();
        using (var gzip = new BufferedStream(new GZipStream(output, CompressionLevel.Fastest), 64 * 1024))
        {
            Span<byte> header = stackalloc byte[HeaderSize];
            Magic.CopyTo(header);
            BinaryPrimitives.WriteUInt32BigEndian(header[4..], (uint)list.Exact.Count);
            BinaryPrimitives.WriteUInt32BigEndian(header[8..], (uint)list.Suffix.Count);
            gzip.Write(header);
            foreach (var domain in list.Exact.Concat(list.Suffix))
            {
                gzip.Write(Encoding.UTF8.GetBytes(domain));
                gzip.WriteByte((byte)'\n');
            }
        }
        return output.ToArray();
    }

    public static ParsedList Decode(byte[] blob)
    {
        using var content = new MemoryStream();
        using (var gzip = new GZipStream(new MemoryStream(blob), CompressionMode.Decompress))
        {
            gzip.CopyTo(content);
        }

        var data = content.GetBuffer().AsSpan(0, (int)content.Length);
        if (data.Length < HeaderSize || !data.StartsWith(Magic))
        {
            throw new InvalidDataException("invalid blocklist blob header");
        }
        var exact = BinaryPrimitives.ReadUInt32BigEndian(data[4..]);
        var suffix = BinaryPrimitives.ReadUInt32BigEndian(data[8..]);
        var domains = data[HeaderSize..];
        if ((ulong)exact + suffix > (ulong)domains.Length)
        {
            throw new InvalidDataException("corrupt blocklist blob counts");
        }
        return new ParsedList(ReadLines(ref domains, (int)exact), ReadLines(ref domains, (int)suffix));
    }

    private static string[] ReadLines(ref Span<byte> data, int count)
    {
        var lines = new string[count];
        for (var i = 0; i < count; i++)
        {
            var end = data.IndexOf((byte)'\n');
            if (end < 0)
            {
                throw new InvalidDataException("truncated blocklist blob");
            }
            lines[i] = Encoding.UTF8.GetString(data[..end]);
            data = data[(end + 1)..];
        }
        return lines;
    }
}
