# Unreleased

## OAuth state validation

Pending session state now expires after five minutes by default, with a configurable lifetime of 1–900 seconds. Expired, untimestamped and malformed stored state is rejected. Existing pending logins created without expiry metadata must restart after upgrading. Matching state is consumed once and retains its original PKCE verifier.

Provider-error callbacks without matching unexpired state are now rejected with `OAuthStateException`. Error callbacks with valid state consume it and continue to raise `OAuthProviderException`.

The `OAuthStateStoreInterface` method signatures are unchanged. Custom stores must enforce bounded expiry and atomic single-use consumption. Existing `SessionOAuthStateStore` construction continues to work; `lifetimeSeconds` and `clock` are optional constructor arguments.

## Sign-in throttling

`OAuth2AuthStrategy` accepts an optional `signInThrottle`. Configure persistent, separate budgets for initiation and callback to reject excess attempts before provider requests. The SQLite store uses an atomic transaction across PHP processes on one host; multi-host applications must provide an appropriately shared atomic store.

`SignInClient` validates server connection addresses and ignores untrusted forwarding headers. `SignInThrottleFilter` integrates with Core's exception-filter contract to produce HTTP `429`, `Retry-After` and `Cache-Control: no-store` responses.

See [OAuth sign-in protection](../oauth-sign-in.md) for configuration, storage requirements and HTTP handling. Throttling remains opt-in so applications can explicitly choose the persistent store, policy and current-request identity source appropriate to their deployment.
