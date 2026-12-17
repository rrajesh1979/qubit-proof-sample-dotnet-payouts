using System.Security.Cryptography;

namespace Payouts.Storage;

/// <summary>
/// Envelope encryption for payout batches at rest: each batch gets a fresh AES-256 data key, and the
/// data key is stored wrapped with the vault's RSA key.
/// </summary>
public sealed class DataKeyVault
{
    private readonly RSA _rsa;

    public DataKeyVault(RSA rsa)
    {
        _rsa = rsa;
    }

    public SealedBatch Seal(byte[] batch)
    {
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);
        byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
        byte[] ciphertext = new byte[batch.Length];
        byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
        using (var aes = new AesGcm(dataKey, tag.Length))
        {
            aes.Encrypt(nonce, batch, ciphertext, tag);
        }
        byte[] wrappedKey = PqKeyWrap.Wrap(_rsa, dataKey, RSAEncryptionPadding.OaepSHA256);
        return new SealedBatch(wrappedKey, nonce, ciphertext, tag);
    }

    public byte[] Open(SealedBatch sealedBatch)
    {
        byte[] dataKey = UnwrapKey(sealedBatch.WrappedKey);
        byte[] plaintext = new byte[sealedBatch.Ciphertext.Length];
        using var aes = new AesGcm(dataKey, sealedBatch.Tag.Length);
        aes.Decrypt(sealedBatch.Nonce, sealedBatch.Ciphertext, sealedBatch.Tag, plaintext);
        return plaintext;
    }

    public byte[] UnwrapKey(byte[] wrappedKey) =>
        PqKeyWrap.Unwrap(_rsa, wrappedKey, RSAEncryptionPadding.OaepSHA256);
}

public sealed record SealedBatch(byte[] WrappedKey, byte[] Nonce, byte[] Ciphertext, byte[] Tag);
