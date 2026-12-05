using System.Security.Cryptography;
using System.Text;
using Payouts.Statements;

namespace Payouts.Tests;

public class StatementSignerTests
{
    private static readonly RSA FinanceKey = RSA.Create(2048);

    [Fact]
    public void SignedStatementsVerify()
    {
        var signer = new StatementSigner(FinanceKey);
        var statement = Encoding.UTF8.GetBytes("2026-11: 1,204 payouts, EUR 3,402,118.20");

        Assert.True(signer.Verify(statement, signer.Sign(statement)));
    }

    [Fact]
    public void EditedStatementsDoNotVerify()
    {
        var signer = new StatementSigner(FinanceKey);
        var signature = signer.Sign(Encoding.UTF8.GetBytes("total EUR 100.00"));

        Assert.False(signer.Verify(Encoding.UTF8.GetBytes("total EUR 900.00"), signature));
    }
}
