using System.Security.Cryptography;
using System.Text;
using Payouts.Storage;

namespace Payouts.Tests;

public class DataKeyVaultTests
{
    private static readonly RSA VaultKey = RSA.Create(3072);

    [Fact]
    public void SealedBatchesOpen()
    {
        var vault = new DataKeyVault(VaultKey);
        var batch = Encoding.UTF8.GetBytes("payee=ACME;amount=1250.00;currency=EUR");

        var sealedBatch = vault.Seal(batch);

        Assert.Equal(batch, vault.Open(sealedBatch));
    }

    [Fact]
    public void EveryBatchGetsItsOwnDataKey()
    {
        var vault = new DataKeyVault(VaultKey);
        var a = vault.Seal(new byte[] { 1, 2, 3 });
        var b = vault.Seal(new byte[] { 1, 2, 3 });

        Assert.NotEqual(vault.UnwrapKey(a.WrappedKey), vault.UnwrapKey(b.WrappedKey));
    }

    [Fact]
    public void KeysWrappedBeforeAnUpgradeStillOpen()
    {
        // A data key stored by an earlier release: RSA-OAEP-SHA256 straight into a fixed buffer.
        var dataKey = RandomNumberGenerator.GetBytes(32);
        var stored = new byte[VaultKey.KeySize / 8];
        Assert.True(VaultKey.TryEncrypt(dataKey, stored, RSAEncryptionPadding.OaepSHA256, out _));

        Assert.Equal(dataKey, new DataKeyVault(VaultKey).UnwrapKey(stored));
    }

    [Fact]
    public void TamperedBatchesAreRejected()
    {
        var vault = new DataKeyVault(VaultKey);
        var sealedBatch = vault.Seal(Encoding.UTF8.GetBytes("payee=ACME"));
        sealedBatch.Ciphertext[0] ^= 1;

        Assert.ThrowsAny<CryptographicException>(() => vault.Open(sealedBatch));
    }
}
