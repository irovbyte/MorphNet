namespace MorphNet.Core.Protocol;

internal readonly record struct FrameInfo(
    ulong SessionId,
    ulong Seq,
    FrameType Type,
    int DataLen,
    int Consumed);
