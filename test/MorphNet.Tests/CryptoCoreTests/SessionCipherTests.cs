namespace MorphNet.Tests.CryptoCoreTests;

public sealed class SessionCipherTests
{
    [Theory]
    [InlineData(CipherKind.AesGcm)]
    [InlineData(CipherKind.ChaCha20)]
    public void ClientAndServerCanEncryptAndDecrypt(CipherKind kind)
    {
        var secret = RandomNumberGenerator.GetBytes(SessionCipher.KeySize);
        var sessionId = RandomNumberGenerator.GetBytes(8);

        using var client = new SessionCipher(secret, sessionId, isClient: true, kind);
        using var server = new SessionCipher(secret, sessionId, isClient: false, kind);

        byte[] aad = [1, 2, 3, 4];
        var plain = "Hello, world!"u8.ToArray();
        var cipher = new byte[plain.Length];
        var tag = new byte[SessionCipher.TagSize];
        var back = new byte[plain.Length];

        client.Encrypt(seq: 1, aad, plain, cipher, tag);
        server.Decrypt(seq: 1, aad, cipher, tag, back);

        Assert.Equal(plain, back);
    }

    [Fact]
    public void BrokenHeaderIsRejected()
    {
        var secret = RandomNumberGenerator.GetBytes(SessionCipher.KeySize);
        var sessionId = RandomNumberGenerator.GetBytes(8);

        using var client = new SessionCipher(secret, sessionId, isClient: true);
        using var server = new SessionCipher(secret, sessionId, isClient: false);

        byte[] aad = [1, 2, 3, 4];
        var plain = "Secret message!"u8.ToArray();
        var cipher = new byte[plain.Length];
        var tag = new byte[SessionCipher.TagSize];
        var back = new byte[plain.Length];

        client.Encrypt(seq: 1, aad, plain, cipher, tag);

        aad[0] ^= 0xFF;

        Assert.Throws<AuthenticationTagMismatchException>(() => server.Decrypt(seq: 1, aad, cipher, tag, back));
    }
}
