using System.Security.Cryptography;
using System.Text;

namespace Payouts.Webhooks;

/// <summary>Signs payout webhooks so partners can check they came from us.</summary>
public sealed class WebhookSigner
{
    private readonly ECDsa _signingKey;

    public WebhookSigner(ECDsa signingKey)
    {
        _signingKey = signingKey;
    }

    public string Sign(string payload)
    {
        byte[] body = Encoding.UTF8.GetBytes(payload);
        byte[] signature = PqSign.SignData(_signingKey, body, HashAlgorithmName.SHA256);
        return Convert.ToBase64String(signature);
    }

    public bool Verify(string payload, string signatureHeader)
    {
        byte[] body = Encoding.UTF8.GetBytes(payload);
        byte[] signature = Convert.FromBase64String(signatureHeader);
        return PqSign.VerifyData(_signingKey, body, signature, HashAlgorithmName.SHA256);
    }
}
