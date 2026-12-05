using System.Security.Cryptography;

namespace Payouts.Receipts;

/// <summary>
/// Signs archived receipt files. Receipts can be large, so they are signed as streams. qubit-proof's rule
/// fixer deliberately leaves this shape alone: it only rewrites one-shot byte[] calls.
/// </summary>
public sealed class ReceiptSigner
{
    private readonly ECDsa _key;

    public ReceiptSigner(ECDsa key)
    {
        _key = key;
    }

    public byte[] Sign(Stream receipt)
    {
        return _key.SignData(receipt, HashAlgorithmName.SHA256);
    }

    public bool Verify(Stream receipt, byte[] signature)
    {
        return _key.VerifyData(receipt, signature, HashAlgorithmName.SHA256);
    }
}
