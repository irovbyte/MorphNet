namespace MorphNet.Core.Crypto;

/// <summary>
/// Шифрование и дешифрование пакетов с использованием AES-GCM или ChaCha20-Poly1305. Класс поддерживает выбор режима шифрования и управление ключами для клиентской и серверной стороны.
/// </summary>

//режим шифрования, используемый для сессии
public enum CipherKind : byte
{
    AesGcm = 1,
    ChaCha20 = 2
}

//шифратор
internal sealed class SessionCipher : IDisposable
{
    public const int KeySize = 32; //размер ключа в байтах
    public const int NonceSize = 12; //размер nonce в байтах
    public const int TagSize = 16; //размер тега в байтах

    //шифратор для передачи
    private readonly AesGcm? _txAes;
    private readonly AesGcm? _rxAes;
    private readonly ChaCha20Poly1305? _txCha;
    private readonly ChaCha20Poly1305? _rxCha;

    public CipherKind Kind { get; } //используемый режим шифрования

    //выбор наиболее быстрого шифра, поддерживаемого на текущей платформе
    public static CipherKind SelectFastCipher()
    {
        var hasHwAes = AesGcm.IsSupported && (AesX86.IsSupported || AesArm.IsSupported);
        return hasHwAes ? CipherKind.AesGcm : CipherKind.ChaCha20;
    }

    public SessionCipher(
        ReadOnlySpan<byte> secret,
        ReadOnlySpan<byte> sessionId,
        bool isClient,
        CipherKind? kind = null)
    {
        if (secret.Length != KeySize)
        {
            throw new ArgumentException($"Secret must be {KeySize} bytes long.", nameof(secret));
        }
        Kind = kind ?? SelectFastCipher();

        //выделение буферов для ключей
        Span<byte> c2s = stackalloc byte[KeySize];
        Span<byte> s2c = stackalloc byte[KeySize];

        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, c2s, sessionId, "c2s"u8);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, s2c, sessionId, "s2c"u8);

            //проврека сервер клиент
            ReadOnlySpan<byte> txKey = isClient ? c2s : s2c;
            ReadOnlySpan<byte> rxKey = isClient ? s2c : c2s;

            if (Kind == CipherKind.AesGcm)
            {
                _txAes = new AesGcm(txKey, TagSize);
                _rxAes = new AesGcm(rxKey, TagSize);
            }
            else
            {
                _txCha = new ChaCha20Poly1305(txKey);
                _rxCha = new ChaCha20Poly1305(rxKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(c2s);
            CryptographicOperations.ZeroMemory(s2c);
        }
    }

    private static void WriteNonce(ulong seq, Span<byte> nonce)
    {
        nonce[..4].Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], seq);
    }

    public void Encrypt(ulong seq, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> src, Span<byte> dst, Span<byte> tag)
    {
        //однаразовый замок 12 байт
        Span<byte> nonce = stackalloc byte[NonceSize];
        WriteNonce(seq, nonce);

        if (_txAes is not null)
        {
            _txAes.Encrypt(nonce, src, dst, tag, aad);
        }
        else
        {
            _txCha!.Encrypt(nonce, src, dst, tag, aad);
        }
    }

    public void Decrypt(ulong seq, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> src, ReadOnlySpan<byte> tag, Span<byte> dst)
    {
        //однаразовый замок 12 байт
        Span<byte> nonce = stackalloc byte[NonceSize];
        WriteNonce(seq, nonce);

        if (_rxAes is not null)
        {
            _rxAes.Decrypt(nonce, src, tag, dst, aad);
        }
        else
        {
            _rxCha!.Decrypt(nonce, src, tag, dst, aad);
        }
    }

    public void Dispose()
    {
        _rxAes?.Dispose();
        _txAes?.Dispose();
        _rxCha?.Dispose();
        _txCha?.Dispose();
    }
}
