namespace MorphNet.Tests.ProtocolTests;

public sealed class FrameCodecTests
{
    [Fact]
    public void PackAndUnpackWithPaddingAndSplitStream()
    {
        var secret = Rng.GetBytes(SessionCipher.KeySize);
        ulong sid = 0x1122334455667788;
        var sidBytes = BitConverter.GetBytes(sid);

        using var client = new SessionCipher(secret, sidBytes, isClient: true);
        using var server = new SessionCipher(secret, sidBytes, isClient: false);

        var replay = new ReplayWindow();

        var msg1 = "Запрос в инет"u8.ToArray();
        var msg2 = "Второй пакет"u8.ToArray();
        var wire = new byte[512];

        var len1 = FrameCodec.Pack(sid, seq: 1, client, FrameType.Data, msg1, wire, padLen: 30);
        var len2 = FrameCodec.Pack(sid, seq: 2, client, FrameType.Ping, msg2, wire.AsSpan(len1));
        var totalWire = len1 + len2;

        var outBuf = new byte[512];

        var status = FrameCodec.Unpack(wire.AsSpan(0, 20), server, replay, outBuf, out _);
        Assert.Equal(UnpackStatus.NeedMoreData, status);

        status = FrameCodec.Unpack(wire.AsSpan(0, totalWire), server, replay, outBuf, out var info1);
        Assert.Equal(UnpackStatus.Ok, status);
        Assert.Equal(sid, info1.SessionId);
        Assert.Equal(FrameType.Data, info1.Type);
        Assert.Equal(msg1, outBuf.AsSpan(0, info1.DataLen).ToArray());

        var rest = wire.AsSpan(info1.Consumed, totalWire - info1.Consumed);
        status = FrameCodec.Unpack(rest, server, replay, outBuf, out var info2);
        Assert.Equal(UnpackStatus.Ok, status);
        Assert.Equal(FrameType.Ping, info2.Type);
        Assert.Equal(msg2, outBuf.AsSpan(0, info2.DataLen).ToArray());
    }

    [Fact]
    public void REplayAndBrokenPacketArwBlockedWithoutBreakingWindow()
    {
        var secret = Rng.GetBytes(SessionCipher.KeySize);
        ulong sid = 42;
        var sidBytes = BitConverter.GetBytes(sid);

        using var client = new SessionCipher(secret, sidBytes, isClient: true);
        using var server = new SessionCipher(secret, sidBytes, isClient: false);

        var replay = new ReplayWindow();

        var msg = "Test attack"u8.ToArray();
        var wire = new byte[256];
        var len = FrameCodec.Pack(sid, seq: 10, client, FrameType.Data, msg, wire);

        var fake = wire[..len];
        fake[20] ^= 0xFF; // Corrupt the packet

        var outBuf = new byte[256];

        Assert.Equal(UnpackStatus.BadAuth, FrameCodec.Unpack(fake, server, replay, outBuf, out _));

        Assert.Equal(UnpackStatus.Ok, FrameCodec.Unpack(wire.AsSpan(0, len), server, replay, outBuf, out _));

        Assert.Equal(UnpackStatus.Replay, FrameCodec.Unpack(wire.AsSpan(0, len), server, replay, outBuf, out _));
    }
}
