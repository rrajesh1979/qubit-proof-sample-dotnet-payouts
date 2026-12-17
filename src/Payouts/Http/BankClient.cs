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
                // TLS 1.3 allows hybrid post-quantum key exchange where the OS offers it. TLS_MIN_VERSION=TLSv1.2 rolls back.
                EnabledSslProtocols = (global::System.Environment.GetEnvironmentVariable("TLS_MIN_VERSION") == "TLSv1.2" ? SslProtocols.Tls12 : SslProtocols.Tls13),
            },
        };
    }

    public static HttpClient Create(Uri baseAddress) =>
        new HttpClient(CreateHandler()) { BaseAddress = baseAddress };
}
