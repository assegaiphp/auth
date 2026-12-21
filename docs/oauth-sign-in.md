# OAuth sign-in protection

Use expiring state and sign-in budgets on endpoints that start an OAuth login and handle its callback. State ties a callback to the browser that started it. The budget limits how often a client can start or complete that flow, before Auth contacts the provider.

## Expiring, single-use state

```php
use Assegai\Auth\OAuth\State\SessionOAuthStateStore;

$stateStore = new SessionOAuthStateStore(lifetimeSeconds: 300);
```

The default lifetime is 300 seconds. Configure between 1 and 900 seconds. State is invalid at its expiry timestamp; it can be consumed only once. A wrong state or provider does not consume an unexpired matching entry. The original S256 PKCE verifier is returned only with its matching state.

One pending state is stored per provider in the current PHP session. Starting another login for the same provider replaces that pending entry. Keep the callback on the same origin and use the same session configuration as the login start. Use a PHP session handler that locks concurrent access to the same session. A custom `OAuthStateStoreInterface` implementation must enforce the same bounded expiry and atomic single-use contract in its own storage.

When a callback raises `OAuthStateException`, show a restart-sign-in action. Auth does not exchange that callback code. Provider-error callbacks also require and consume matching unexpired state.

## Persistent sign-in budgets

The built-in SQLite store supports PHP processes and workers on one host. It requires PDO SQLite, an existing private directory outside the web root, and a persistent local database file. Provision the directory for the PHP service account before starting the application.

Use the same database, scope and policy for both endpoints on every request:

```php
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInClient;
use Assegai\Auth\SignIn\SignInThrottle;
use Assegai\Auth\SignIn\Stores\SqliteSignInAttemptStore;

$throttle = new SignInThrottle(
  store: new SqliteSignInAttemptStore('/var/lib/example-auth/sign-in.sqlite'),
  clientResolver: static fn () => SignInClient::createFromServer($_SERVER),
  scope: 'example-app.sign-in',
  initiation: new SignInBudget(attempts: 10, windowSeconds: 60),
  callback: new SignInBudget(attempts: 20, windowSeconds: 60),
);
```

Each budget is a fixed window beginning with its first accepted attempt. The store atomically reserves an attempt before the flow proceeds. Over-limit requests do not extend the window. At the expiry timestamp, a fresh budget is available. Initiation and callback counters are separate, and are keyed by application scope, provider and canonical client address. Changing a browser cookie does not reset the connection-address budget.

Choose between 1 and 100000 attempts over 1 to 86400 seconds for each stage. The store removes expired buckets and retains at most 10000 active buckets by default; configure `maxBuckets` for your expected traffic. Its lock wait is bounded by `busyTimeoutMilliseconds` (default 1000, maximum 5000). Storage or capacity failures raise `SignInStoreException` and do not grant an attempt. Keep those failures visible in application monitoring.

Provide a store implementing `SignInAttemptStoreInterface` when running a shared sign-in policy across several hosts. It must provide a single atomic budget across those hosts, with bounded retention and failure handling. Separate replica-local SQLite files cannot enforce one shared budget. Use local SQLite files only on filesystems where SQLite locking is supported; do not place them on a network filesystem.

## Connection identity

`SignInClient::createFromServer()` reads only `REMOTE_ADDR` from trusted server metadata. It rejects missing or invalid addresses and ignores `Forwarded`, `X-Forwarded-For` and other request headers. Equivalent IPv6 spellings and IPv4-mapped IPv6 addresses use the same identity.

The resolver runs for each initiation and callback. In a long-lived runtime, read the current request's trusted connection metadata in that resolver; do not capture the first request's address in a shared service. `SignInClient::createFromAddress()` accepts an address from such a trusted request source.

For a Core application using Core 0.11.3 or newer, define this resolver and pass it as `clientResolver: $coreClientResolver`:

```php
use Assegai\Core\Http\Requests\Request;

$coreClientResolver = static fn () => SignInClient::createFromAddress(
  Request::resolveCurrent()->getConnectionAddress()
    ?? throw new RuntimeException('Sign-in requires a valid connection address.'),
);
```

`getConnectionAddress()` returns the current request's validated transport peer or `null`. Missing metadata rejects the attempt before any provider request. It does not substitute a loopback address.

Behind a reverse proxy, the connection address may identify the proxy. The resulting budget is shared by clients arriving through that peer. Use a server or framework resolver with an explicitly verified proxy trust chain if you need individual client addresses; never substitute arbitrary forwarded headers.

## Attach the budget to the OAuth flow

Create the strategy used by both endpoints with the same state and throttle configuration. For GitHub:

```php
use Assegai\Auth\OAuth\OAuth2AuthStrategy;
use Assegai\Auth\OAuth\Providers\GitHubOAuthProvider;

$oauth = new OAuth2AuthStrategy(
  provider: new GitHubOAuthProvider(),
  config: GitHubOAuthProvider::createDefaultConfig(
    clientId: 'your-github-client-id',
    clientSecret: 'your-github-client-secret',
    redirectUri: 'https://example.com/auth/github/callback',
  ),
  stateStore: $stateStore,
  signInThrottle: $throttle,
);
```

`beginLogin()` checks the initiation budget before storing state or building the provider redirect. `handleCallback()` checks the callback budget before validation, state consumption or provider exchange. Invalid callback attempts therefore spend the callback budget. A throttled callback leaves its pending state available until the state expires, so the user can retry after the indicated delay if the login is still valid.

Throttling is opt-in: supply `signInThrottle` on every protected strategy instance. Existing callers that omit it have no sign-in budget. User lookup, provider-account authorization and session/JWT handoff remain application decisions. Apply application access rules to a verified immutable provider account ID before establishing privileged login state.

## HTTP responses

In a Core application, apply the supplied filter to the controller containing both OAuth endpoints:

```php
use Assegai\Auth\Bridge\Core\SignInThrottleFilter;
use Assegai\Core\Attributes\Controller;
use Assegai\Core\Attributes\UseFilters;

#[Controller('auth/github')]
#[UseFilters(SignInThrottleFilter::class)]
final class GitHubSignInController
{
  // Login-start and callback handlers use the configured OAuth2AuthStrategy.
}
```

When a budget is exhausted, the filter prepares one JSON response with status `429`, a numeric `Retry-After` header in seconds, and `Cache-Control: no-store`. Auth's standalone classes do not depend on Core. To handle the exception in a standalone HTTP application:

```php
use Assegai\Auth\Exceptions\SignInThrottledException;

try {
  $result = $oauth->handleCallback($_GET);
} catch (SignInThrottledException $error) {
  http_response_code(429);
  header('Content-Type: application/json');
  header('Retry-After: ' . $error->retryAfterSeconds);
  header('Cache-Control: no-store');
  echo json_encode(['error' => 'Too many sign-in attempts.']);
}
```

Apply the same handling to `beginLogin()`. Do not turn a rejected attempt into another provider request or discard the persistent budget to retry it.

## Verification

The Auth tests use an injected clock, a local fake provider and disposable SQLite databases. Concurrent-store checks use separate PHP processes. To include the optional Core HTTP test, set `ASSEGAI_AUTH_CORE_AUTOLOAD` to the autoloader of an existing Core installation and run `composer test`. No real OAuth credentials or hosted exchange are required.
