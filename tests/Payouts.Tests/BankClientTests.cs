using System.Security.Authentication;
using Payouts.Http;

namespace Payouts.Tests;

public class BankClientTests
{
    [Fact]
    public void ClientOnlyAllowsTlsOnePointTwoOrNewer()
    {
        var protocols = BankClient.CreateHandler().SslOptions.EnabledSslProtocols;

        Assert.NotEqual(SslProtocols.None, protocols);
        Assert.All(protocols.ToString().Split(", "), name => Assert.Contains(name, new[] { "Tls12", "Tls13" }));
    }
}
