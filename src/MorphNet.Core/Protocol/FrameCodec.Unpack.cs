namespace MorphNet.Core.Protocol;

internal static partial class FrameCodec
{
    public static UnpackStatus Unpack(
        ReadOnlySpan<byte> src,
        SessionCipher cipher,
        ReplayWindow replay,
        Span<byte> dst,
        out FrameInfo info)
    {
        info = default;

        if (src.Length < MinFrameSize)
        {
            return UnpackStatus.NeedMoreData; //необходимо больше данных для распаковки кадра
        }

        var header = src[..HeaderSize];
        var sessionId = BinaryPrimitives.ReadUInt64BigEndian(header[..8]);
        var seq = BinaryPrimitives.ReadUInt64BigEndian(header[8..16]);
        var bodyLen = BinaryPrimitives.ReadUInt16BigEndian(header[16..18]);

        if (bodyLen < BodyHeaderSize)
        {
            return UnpackStatus.BadAuth; //неверный кадр
        }

        var totalLen = HeaderSize + bodyLen + TagSize;
        if (src.Length < totalLen)
        {
            return UnpackStatus.NeedMoreData; //необходимо больше данных для распаковки кадра
        }

        if (!replay.Check(seq))
        {
            return UnpackStatus.Replay; //повторная атака
        }

        var rented = ArrayPool<byte>.Shared.Rent(bodyLen);
        var plain = rented.AsSpan()[..bodyLen];

        try
        {
            var cipherSrc = src.Slice(HeaderSize, bodyLen);
            var tagSrc = src.Slice(HeaderSize + bodyLen, TagSize);

            try
            {
                cipher.Decrypt(seq, header, cipherSrc, tagSrc, plain);
            }
            catch (CryptographicException)
            {
                return UnpackStatus.BadAuth; //неверный кадр

            }
            replay.Mark(seq);

            var type = (FrameType)plain[0];
            var padLen = plain[1];

            if (BodyHeaderSize + padLen > bodyLen)
            {
                return UnpackStatus.BadAuth; //неверный кадр
            }

            var dataLen = bodyLen - BodyHeaderSize - padLen;
            if (dst.Length < dataLen)
            {
                throw new ArgumentException("Buffer too small", nameof(dst)); //буфер назначения слишком мал
            }

            plain.Slice(BodyHeaderSize, dataLen).CopyTo(dst);
            info = new FrameInfo(sessionId, seq, type, dataLen, totalLen);
            return UnpackStatus.Ok;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
