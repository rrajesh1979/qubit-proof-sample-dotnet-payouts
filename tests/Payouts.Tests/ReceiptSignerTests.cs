using System.Security.Cryptography;
using Payouts.Receipts;

namespace Payouts.Tests;

public class ReceiptSignerTests
{
    [Fact]
    public void ReceiptsVerify()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signer = new ReceiptSigner(key);
        var receipt = RandomNumberGenerator.GetBytes(100_000);

        var signature = signer.Sign(new MemoryStream(receipt));

        Assert.True(signer.Verify(new MemoryStream(receipt), signature));
    }
}
