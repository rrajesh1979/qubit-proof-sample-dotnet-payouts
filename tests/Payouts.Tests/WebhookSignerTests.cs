using System.Security.Cryptography;
using System.Text;
using Payouts.Webhooks;

namespace Payouts.Tests;

public class WebhookSignerTests
{
    private static readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    [Fact]
    public void SignedWebhooksVerify()
    {
        var signer = new WebhookSigner(Key);
        var payload = "{\"payout\":\"po_123\",\"status\":\"paid\"}";

        Assert.True(signer.Verify(payload, signer.Sign(payload)));
    }

    [Fact]
    public void ChangedPayloadsDoNotVerify()
    {
        var signer = new WebhookSigner(Key);
        var signature = signer.Sign("{\"payout\":\"po_123\",\"status\":\"paid\"}");

        Assert.False(signer.Verify("{\"payout\":\"po_123\",\"status\":\"failed\"}", signature));
    }

    [Fact]
    public void SignaturesFromBeforeAnUpgradeStillVerify()
    {
        var payload = "{\"payout\":\"po_9\",\"status\":\"paid\"}";
        var old = Convert.ToBase64String(Key.SignHash(SHA256.HashData(Encoding.UTF8.GetBytes(payload))));

        Assert.True(new WebhookSigner(Key).Verify(payload, old));
    }
}
