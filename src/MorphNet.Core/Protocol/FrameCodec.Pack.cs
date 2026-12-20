namespace MorphNet.Core.Protocol;

internal static partial class FrameCodec
{
    public static int Pack(
    ulong sessionId,
    ulong seq,
    SessionCipher cipher,
    FrameType type,
    ReadOnlySpan<byte> payload,
    Span<byte> dst,
    byte padLen = 0)
    {
        var bodyLen = BodyHeaderSize + payload.Length + padLen;
        if (bodyLen > ushort.MaxValue)
        {
            throw new ArgumentException($"Payload is too large: {payload.Length} bytes.", nameof(payload)); // полезная нагрузка слишком велика
        }

        var totalLen = HeaderSize + bodyLen + TagSize;
        if (dst.Length < totalLen)
        {
            throw new ArgumentException($"Destination buffer is too small: {dst.Length} bytes.", nameof(dst)); //буфер назначения слишком мал
        }

        //запись заголовка
        var header = dst[..HeaderSize];
        BinaryPrimitives.WriteUInt64BigEndian(header[..8], sessionId);
        BinaryPrimitives.WriteUInt64BigEndian(header[8..16], seq);
        BinaryPrimitives.WriteUInt16BigEndian(header[16..18], (ushort)bodyLen);

        //временный буфер для тела кадра
        var rented = ArrayPool<byte>.Shared.Rent(bodyLen);
        var plain = rented.AsSpan()[..bodyLen];

        try
        {
            plain[0] = (byte)type;
            plain[1] = padLen;
            payload.CopyTo(plain[BodyHeaderSize..(BodyHeaderSize + payload.Length)]);

            if (padLen > 0)
            {
                plain[(BodyHeaderSize + payload.Length)..].Clear(); //заполнение нулями
            }

            //шифрование тела кадра
            var cipherDst = dst.Slice(HeaderSize, bodyLen);
            var tagDst = dst.Slice(HeaderSize + bodyLen, TagSize);
            cipher.Encrypt(seq, header, plain, cipherDst, tagDst);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            ArrayPool<byte>.Shared.Return(rented);
        }

        return totalLen;
    }
}
