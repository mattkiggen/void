using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace VoidDns.Protocol;

/// <summary>DNS response codes (RFC 1035).</summary>
internal static class Rcode
{
    public const byte Success = 0;
    public const byte FormatError = 1;
    public const byte ServerFailure = 2;
    public const byte NameError = 3;

    public static string Name(byte rcode) => rcode switch
    {
        Success => "NOERROR",
        FormatError => "FORMERR",
        ServerFailure => "SERVFAIL",
        NameError => "NXDOMAIN",
        _ => string.Create(CultureInfo.InvariantCulture, $"RCODE{rcode}"),
    };
}

/// <summary>Common DNS record types.</summary>
internal static class RecordType
{
    public const ushort A = 1;
    public const ushort NS = 2;
    public const ushort CNAME = 5;
    public const ushort SOA = 6;
    public const ushort PTR = 12;
    public const ushort MX = 15;
    public const ushort TXT = 16;
    public const ushort AAAA = 28;
    public const ushort SRV = 33;
    public const ushort OPT = 41;
    public const ushort SVCB = 64;
    public const ushort HTTPS = 65;
    public const ushort ANY = 255;

    public static string Name(ushort type) => type switch
    {
        A => "A",
        NS => "NS",
        CNAME => "CNAME",
        SOA => "SOA",
        PTR => "PTR",
        MX => "MX",
        TXT => "TXT",
        AAAA => "AAAA",
        SRV => "SRV",
        SVCB => "SVCB",
        HTTPS => "HTTPS",
        ANY => "ANY",
        _ => string.Create(CultureInfo.InvariantCulture, $"TYPE{type}"),
    };
}

internal static class BlockMode
{
    public const string Null = "null";
    public const string NxDomain = "nxdomain";

    public static bool IsValid(string? mode) => mode is Null or NxDomain;
}

/// <summary>The 12-byte RFC 1035 DNS message header.</summary>
internal readonly record struct DnsHeader(
    ushort Id, ushort Flags, ushort QdCount, ushort AnCount, ushort NsCount, ushort ArCount)
{
    public const int Size = 12;

    public bool IsResponse => (Flags & 0x8000) != 0;
    public bool Truncated => (Flags & 0x0200) != 0;
    public bool RecursionDesired => (Flags & 0x0100) != 0;
    public byte Rcode => (byte)(Flags & 0x000F);

    public static bool TryParse(ReadOnlySpan<byte> packet, out DnsHeader header)
    {
        if (packet.Length < Size)
        {
            header = default;
            return false;
        }
        header = new DnsHeader(
            BinaryPrimitives.ReadUInt16BigEndian(packet),
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]),
            BinaryPrimitives.ReadUInt16BigEndian(packet[4..]),
            BinaryPrimitives.ReadUInt16BigEndian(packet[6..]),
            BinaryPrimitives.ReadUInt16BigEndian(packet[8..]),
            BinaryPrimitives.ReadUInt16BigEndian(packet[10..]));
        return true;
    }
}

/// <summary>A DNS question. <see cref="Raw"/> is its wire form, a slice of the packet it came from.</summary>
internal readonly record struct DnsQuestion(string Name, ushort Type, ushort Class, ReadOnlyMemory<byte> Raw);

/// <summary>TTL and status details that decide whether a response can be cached.</summary>
internal readonly record struct CacheInfo(byte Rcode, bool Truncated, uint MinTtl);

/// <summary>Reads and builds DNS wire packets.</summary>
internal static class DnsMessage
{
    public const ushort ClassIN = 1;

    private const int MaxPointerJumps = 64;
    private const int MaxNameBytes = 255;
    private const uint BlockedTtl = 60;
    private const int MinUdpPayload = 512;
    private const ushort FlagTruncated = 0x0200;
    private const uint EdnsDnssecOkBit = 0x8000;
    private const int OptRecordSize = 11;

    /// <summary>Parses the header and all questions. Returns false if the packet is malformed.</summary>
    public static bool TryParseQuery(ReadOnlyMemory<byte> packet, out DnsHeader header, out List<DnsQuestion> questions)
    {
        questions = [];
        var span = packet.Span;
        if (!DnsHeader.TryParse(span, out header))
        {
            return false;
        }

        var offset = DnsHeader.Size;
        for (var i = 0; i < header.QdCount; i++)
        {
            if (!TryReadName(span, offset, out var name, out var next) || next + 4 > span.Length)
            {
                return false;
            }
            var end = next + 4;
            questions.Add(new DnsQuestion(
                name,
                BinaryPrimitives.ReadUInt16BigEndian(span[next..]),
                BinaryPrimitives.ReadUInt16BigEndian(span[(next + 2)..]),
                packet[offset..end]));
            offset = end;
        }
        return true;
    }

    /// <summary>Builds a minimal recursive query.</summary>
    public static byte[] BuildQuery(ushort id, string domain, ushort type, ushort @class = ClassIN)
    {
        var name = EncodeName(domain);
        var packet = new byte[DnsHeader.Size + name.Length + 4];
        WriteHeader(packet, id, flags: 0x0100, questions: 1); // RD=1
        name.CopyTo(packet.AsSpan(DnsHeader.Size));
        var tail = packet.AsSpan(DnsHeader.Size + name.Length);
        BinaryPrimitives.WriteUInt16BigEndian(tail, type);
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..], @class);
        return packet;
    }

    /// <summary>
    /// Builds the reply for a blocked question. "nxdomain" mode returns NXDOMAIN. "null" mode returns
    /// 0.0.0.0 for A, :: for AAAA and an empty answer for other types.
    /// </summary>
    public static byte[] BuildBlockedResponse(in DnsHeader request, in DnsQuestion question, string mode)
    {
        var flags = ReplyFlags(request);
        var raw = question.Raw.Span;
        if (mode == BlockMode.NxDomain)
        {
            var refusal = new byte[DnsHeader.Size + raw.Length];
            WriteHeader(refusal, request.Id, (ushort)(flags | Rcode.NameError), questions: 1);
            raw.CopyTo(refusal.AsSpan(DnsHeader.Size));
            return refusal;
        }

        var dataLength = (question.Class, question.Type) switch
        {
            (ClassIN, RecordType.A) => 4,
            (ClassIN, RecordType.AAAA) => 16,
            _ => 0,
        };
        var response = new byte[DnsHeader.Size + raw.Length + (dataLength > 0 ? 12 + dataLength : 0)];
        WriteHeader(response, request.Id, flags, questions: 1);
        raw.CopyTo(response.AsSpan(DnsHeader.Size));

        if (dataLength > 0)
        {
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6), 1); // ANCOUNT=1
            var answer = response.AsSpan(DnsHeader.Size + raw.Length);
            BinaryPrimitives.WriteUInt16BigEndian(answer, 0xC00C); // Pointer to the question name.
            BinaryPrimitives.WriteUInt16BigEndian(answer[2..], question.Type);
            BinaryPrimitives.WriteUInt16BigEndian(answer[4..], ClassIN);
            BinaryPrimitives.WriteUInt32BigEndian(answer[6..], BlockedTtl);
            BinaryPrimitives.WriteUInt16BigEndian(answer[10..], (ushort)dataLength);
            // The address bytes stay zero: 0.0.0.0 or ::.
        }
        return response;
    }

    /// <summary>Builds a SERVFAIL reply, or returns an empty array if the request has no full header.</summary>
    public static byte[] BuildServFail(ReadOnlyMemory<byte> request)
    {
        var parsed = TryParseQuery(request, out var header, out var questions);
        if (request.Length < DnsHeader.Size)
        {
            return [];
        }

        var raw = parsed && questions.Count > 0 ? questions[0].Raw.Span : default;
        var response = new byte[DnsHeader.Size + raw.Length];
        WriteHeader(response, header.Id, (ushort)(ReplyFlags(header) | Rcode.ServerFailure),
            questions: (ushort)(raw.IsEmpty ? 0 : 1));
        raw.CopyTo(response.AsSpan(DnsHeader.Size));
        return response;
    }

    /// <summary>Reads the RCODE, TC flag and lowest TTL across answer and authority records.</summary>
    public static bool TryGetCacheInfo(ReadOnlySpan<byte> response, out CacheInfo info)
    {
        info = default;
        if (!DnsHeader.TryParse(response, out var header) ||
            !TrySkipQuestions(response, header.QdCount, out var offset))
        {
            return false;
        }

        uint? minTtl = null;
        for (var i = 0; i < header.AnCount + header.NsCount; i++)
        {
            if (!TrySkipName(response, offset, out var next) || next + 10 > response.Length)
            {
                return false;
            }
            var ttl = BinaryPrimitives.ReadUInt32BigEndian(response[(next + 4)..]);
            offset = next + 10 + BinaryPrimitives.ReadUInt16BigEndian(response[(next + 8)..]);
            if (offset > response.Length)
            {
                return false;
            }
            minTtl = Math.Min(minTtl ?? ttl, ttl);
        }
        info = new CacheInfo(header.Rcode, header.Truncated, minTtl ?? 0);
        return true;
    }

    /// <summary>Returns a copy of <paramref name="packet"/> with its transaction ID replaced.</summary>
    public static byte[] WithTransactionId(ReadOnlySpan<byte> packet, ushort id)
    {
        var copy = packet.ToArray();
        if (copy.Length >= 2)
        {
            BinaryPrimitives.WriteUInt16BigEndian(copy, id);
        }
        return copy;
    }

    /// <summary>
    /// Returns <paramref name="response"/> unchanged if it fits the UDP payload size the client accepts: the
    /// EDNS size advertised in the request, or 512 bytes without EDNS, and never more than
    /// <paramref name="maxSize"/>. Otherwise returns an answerless reply with the TC bit set, which tells the
    /// client to retry over TCP.
    /// </summary>
    public static byte[] FitUdp(ReadOnlyMemory<byte> request, byte[] response, int maxSize)
    {
        if (response.Length <= MinUdpPayload)
        {
            return response;
        }
        var hasOpt = TryFindOpt(request.Span, out var size, out var optTtl);
        if (response.Length <= Math.Min(Math.Max(size, MinUdpPayload), maxSize))
        {
            return response;
        }

        var raw = TryParseQuery(request, out _, out var questions) && questions.Count > 0
            ? questions[0].Raw.Span
            : default;
        var reply = new byte[DnsHeader.Size + raw.Length + (hasOpt ? OptRecordSize : 0)];
        WriteHeader(
            reply,
            BinaryPrimitives.ReadUInt16BigEndian(response),
            (ushort)(BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2)) | FlagTruncated),
            questions: (ushort)(raw.IsEmpty ? 0 : 1));
        raw.CopyTo(reply.AsSpan(DnsHeader.Size));

        if (hasOpt)
        {
            // A reply to an EDNS query must carry its own OPT record (RFC 6891).
            BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(10), 1); // ARCOUNT=1
            var opt = reply.AsSpan(DnsHeader.Size + raw.Length); // Root name and empty RDATA stay zero.
            BinaryPrimitives.WriteUInt16BigEndian(opt[1..], RecordType.OPT);
            BinaryPrimitives.WriteUInt16BigEndian(opt[3..], (ushort)maxSize);
            BinaryPrimitives.WriteUInt32BigEndian(opt[5..], optTtl & EdnsDnssecOkBit);
        }
        return reply;
    }

    /// <summary>Finds the EDNS OPT record, returning its UDP payload size and TTL field (extended flags).</summary>
    private static bool TryFindOpt(ReadOnlySpan<byte> request, out int size, out uint ttl)
    {
        (size, ttl) = (0, 0);
        if (!DnsHeader.TryParse(request, out var header) ||
            !TrySkipQuestions(request, header.QdCount, out var offset))
        {
            return false;
        }

        for (var i = 0; i < header.AnCount + header.NsCount + header.ArCount; i++)
        {
            if (!TrySkipName(request, offset, out var next) || next + 10 > request.Length)
            {
                return false;
            }
            if (BinaryPrimitives.ReadUInt16BigEndian(request[next..]) == RecordType.OPT)
            {
                size = BinaryPrimitives.ReadUInt16BigEndian(request[(next + 2)..]);
                ttl = BinaryPrimitives.ReadUInt32BigEndian(request[(next + 4)..]);
                return true;
            }
            offset = next + 10 + BinaryPrimitives.ReadUInt16BigEndian(request[(next + 8)..]);
        }
        return false;
    }

    private static void WriteHeader(Span<byte> packet, ushort id, ushort flags, ushort questions)
    {
        BinaryPrimitives.WriteUInt16BigEndian(packet, id);
        BinaryPrimitives.WriteUInt16BigEndian(packet[2..], flags);
        BinaryPrimitives.WriteUInt16BigEndian(packet[4..], questions);
    }

    /// <summary>Sets QR and RA, and keeps the opcode and RD bit of the request.</summary>
    private static ushort ReplyFlags(in DnsHeader request) => (ushort)(0x8080 | (request.Flags & 0x7900));

    private static bool TryReadName(ReadOnlySpan<byte> packet, int start, out string name, out int next)
    {
        name = "";
        next = 0;
        Span<byte> buffer = stackalloc byte[MaxNameBytes];
        var length = 0;
        var offset = start;
        var jumps = 0;

        while (offset < packet.Length)
        {
            int label = packet[offset];
            if (label == 0)
            {
                if (jumps == 0)
                {
                    next = offset + 1;
                }
                name = Encoding.Latin1.GetString(buffer[..length]);
                return true;
            }

            switch (label & 0xC0)
            {
                case 0xC0: // Compression pointer.
                    if (offset + 1 >= packet.Length)
                    {
                        return false;
                    }
                    if (jumps == 0)
                    {
                        next = offset + 2;
                    }
                    if (++jumps > MaxPointerJumps)
                    {
                        return false;
                    }
                    offset = BinaryPrimitives.ReadUInt16BigEndian(packet[offset..]) & 0x3FFF;
                    continue;
                case not 0: // Reserved label types.
                    return false;
            }

            offset++;
            var separator = length > 0 ? 1 : 0;
            if (offset + label > packet.Length || length + separator + label + 1 > MaxNameBytes)
            {
                return false;
            }
            if (separator > 0)
            {
                buffer[length++] = (byte)'.';
            }
            CopyLower(packet.Slice(offset, label), buffer[length..]);
            length += label;
            offset += label;
        }
        return false;
    }

    private static void CopyLower(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        for (var i = 0; i < source.Length; i++)
        {
            var c = source[i];
            destination[i] = c is >= (byte)'A' and <= (byte)'Z' ? (byte)(c + 32) : c;
        }
    }

    private static bool TrySkipQuestions(ReadOnlySpan<byte> packet, int count, out int offset)
    {
        offset = DnsHeader.Size;
        for (var i = 0; i < count; i++)
        {
            if (!TrySkipName(packet, offset, out var next) || next + 4 > packet.Length)
            {
                return false;
            }
            offset = next + 4;
        }
        return true;
    }

    private static bool TrySkipName(ReadOnlySpan<byte> packet, int start, out int next)
    {
        next = 0;
        var offset = start;
        while (offset < packet.Length)
        {
            int label = packet[offset];
            if (label == 0)
            {
                next = offset + 1;
                return true;
            }
            if ((label & 0xC0) == 0xC0)
            {
                next = offset + 2;
                return next <= packet.Length;
            }
            offset += 1 + label;
            if ((label & 0xC0) != 0 || offset - start > MaxNameBytes)
            {
                return false;
            }
        }
        return false;
    }

    private static byte[] EncodeName(string domain)
    {
        domain = domain.Trim().ToLowerInvariant();
        if (domain.EndsWith('.'))
        {
            domain = domain[..^1];
        }
        if (domain.Length == 0)
        {
            return [0];
        }

        // Every separator becomes a length byte, plus one for the first label and the root byte.
        var encoded = new byte[Encoding.UTF8.GetByteCount(domain) + 2];
        var position = 0;
        foreach (var label in domain.Split('.'))
        {
            var written = Encoding.UTF8.GetBytes(label, encoded.AsSpan(position + 1));
            if (written is 0 or > 63)
            {
                throw new FormatException("malformed dns domain name");
            }
            encoded[position] = (byte)written;
            position += written + 1;
        }
        return encoded.Length <= MaxNameBytes ? encoded : throw new FormatException("malformed dns domain name");
    }
}
