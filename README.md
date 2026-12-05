# dotnet-payouts (sample)

A small .NET payouts service with the quantum-vulnerable shapes qubit-proof's .NET rule fixers cover:

| File | Shape | Fixer |
|---|---|---|
| `src/Payouts/Storage/DataKeyVault.cs` | `rsa.Encrypt` / `rsa.Decrypt` of an AES data key | `dotnet-key-wrap` |
| `src/Payouts/Webhooks/WebhookSigner.cs` | `ecdsa.SignData` / `VerifyData` | `dotnet-hybrid-sign` |
| `src/Payouts/Statements/StatementSigner.cs` | `rsa.SignData` / `VerifyData` with PKCS#1 | `dotnet-hybrid-sign` |
| `src/Payouts/Http/BankClient.cs` | `EnabledSslProtocols = SslProtocols.Tls12` | `dotnet-tls-min` |
| `src/Payouts/Receipts/ReceiptSigner.cs` | `SignData(Stream, ...)` | none: deliberately refused |

```sh
dotnet test tests/Payouts.Tests
```

The tests pass before the fixes, after them without PQ keys, and after them with keys and
`KEY_WRAP_MODE=hybrid PQ_SIGN_MODE=hybrid`.
