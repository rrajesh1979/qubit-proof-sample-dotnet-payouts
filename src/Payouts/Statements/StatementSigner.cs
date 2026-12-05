using System.Security.Cryptography;

namespace Payouts.Statements;

/// <summary>Signs monthly payout statements with the finance team's RSA key.</summary>
public sealed class StatementSigner
{
    private readonly RSA _rsa;

    public StatementSigner(RSA rsa)
    {
        _rsa = rsa;
    }

    public byte[] Sign(byte[] statement)
    {
        return _rsa.SignData(statement, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    public bool Verify(byte[] statement, byte[] signature)
    {
        return _rsa.VerifyData(statement, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }
}
