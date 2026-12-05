using System.Net.Security;
using System.Security.Authentication;

namespace Payouts.Http;

/// <summary>HTTP client for the partner bank's payout API.</summary>
public static class BankClient
{
    public static SocketsHttpHandler CreateHandler()
    {
        return new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12,
            },
        };
    }

    public static HttpClient Create(Uri baseAddress) =>
        new HttpClient(CreateHandler()) { BaseAddress = baseAddress };
}
