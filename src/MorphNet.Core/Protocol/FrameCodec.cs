namespace MorphNet.Core.Protocol;

internal static partial class FrameCodec
{
    public const int HeaderSize = 18; //размер заголовка в байтах
    public const int BodyHeaderSize = 2; // 1 байт Type + 1 байт PadLen
    public const int TagSize = SessionCipher.TagSize;  //размер тега в байтах
    public const int MinFrameSize = HeaderSize + BodyHeaderSize + TagSize; //минимальный размер кадра в байтах
}
