<?php

use Assegai\Auth\Exceptions\OAuthProviderException;
use Assegai\Auth\Exceptions\OAuthStateException;
use Assegai\Auth\Exceptions\SignInThrottledException;
use Assegai\Auth\Exceptions\SignInStoreException;
use Assegai\Auth\Interfaces\SignInAttemptStoreInterface;
use Assegai\Auth\OAuth\OAuth2AuthStrategy;
use Assegai\Auth\OAuth\OAuthProviderConfig;
use Assegai\Auth\OAuth\State\SessionOAuthStateStore;
use Assegai\Auth\OAuth\Support\Pkce;
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInClient;
use Assegai\Auth\SignIn\SignInDecision;
use Assegai\Auth\SignIn\SignInThrottle;
use Assegai\Auth\SignIn\Stores\SqliteSignInAttemptStore;
use Tests\Support\CountingOAuthProvider;
use Tests\Support\MutableClock;

beforeEach(function (): void {
  if (session_status() === PHP_SESSION_ACTIVE) {
    session_destroy();
  }
  $_SESSION = [];
  $this->directory = sys_get_temp_dir() . '/auth-oauth-test-' . bin2hex(random_bytes(8));
  mkdir($this->directory, 0700);
  $this->clock = new MutableClock();
  $this->provider = new CountingOAuthProvider();
  $this->states = new SessionOAuthStateStore(lifetimeSeconds: 30, clock: $this->clock);
  $this->config = new OAuthProviderConfig('local-id', 'unused-local-secret', 'https://example.test/callback', 'https://example.test/authorize', 'https://example.test/token', 'https://example.test/profile');
  $this->throttle = new SignInThrottle(
    store: new SqliteSignInAttemptStore($this->directory . '/attempts.sqlite'),
    clientResolver: fn () => SignInClient::createFromAddress('127.0.0.1'),
    scope: 'oauth-tests',
    initiation: new SignInBudget(1, 10),
    callback: new SignInBudget(1, 10),
    clock: $this->clock,
  );
  $this->strategy = new OAuth2AuthStrategy(provider: $this->provider, config: $this->config,
    stateStore: $this->states, signInThrottle: $this->throttle);
});

afterEach(function (): void {
  unset($this->strategy, $this->throttle);
  if (session_status() === PHP_SESSION_ACTIVE) {
    session_destroy();
  }
  $_SESSION = [];
  foreach (['attempts.sqlite', 'attempts.sqlite-journal', 'attempts.sqlite-wal', 'attempts.sqlite-shm'] as $file) {
    if (is_file($this->directory . '/' . $file)) {
      unlink($this->directory . '/' . $file);
    }
  }
  rmdir($this->directory);
});

it('allows sign-in and preserves the S256 verifier through a single callback', function () {
  $request = $this->strategy->beginLogin();
  $result = $this->strategy->handleCallback(['code' => 'local-code', 'state' => $request->state]);
  expect($this->provider->challengeMethod)->toBe('S256')
    ->and($this->provider->challenge)->toBe(Pkce::createS256Challenge($request->codeVerifier))
    ->and($this->provider->verifier)->toBe($request->codeVerifier)
    ->and($this->provider->exchangeCalls)->toBe(1)
    ->and($this->provider->profileCalls)->toBe(1)
    ->and($result->profile->providerId)->toBe('42');
});

it('rejects an excess initiation before creating state or contacting the provider', function () {
  $request = $this->strategy->beginLogin();
  expect(fn () => $this->strategy->beginLogin())->toThrow(SignInThrottledException::class);
  expect($this->provider->authorizationCalls)->toBe(1)
    ->and($this->states->consume('github', $request->state))->toBe($request->codeVerifier);
});

it('counts invalid callbacks and preserves valid state while throttled until recovery', function () {
  $request = $this->strategy->beginLogin();
  expect(fn () => $this->strategy->handleCallback(['code' => 'local-code', 'state' => 'wrong-state']))
    ->toThrow(OAuthStateException::class);
  $this->clock->timestamp = 1004;
  try {
    $this->strategy->handleCallback(['code' => 'local-code', 'state' => $request->state]);
    test()->fail('Expected the callback budget to be exhausted.');
  } catch (SignInThrottledException $error) {
    expect($error->retryAfterSeconds)->toBe(6)->and($error->getCode())->toBe(429);
  }
  expect($this->provider->exchangeCalls)->toBe(0)->and($this->provider->profileCalls)->toBe(0);
  $this->clock->timestamp = 1010;
  $this->strategy->handleCallback(['code' => 'local-code', 'state' => $request->state]);
  expect($this->provider->exchangeCalls)->toBe(1)->and($this->provider->verifier)->toBe($request->codeVerifier);
});

it('rejects state at expiry before provider exchange', function () {
  $request = $this->strategy->beginLogin();
  $this->clock->timestamp = 1030;
  expect(fn () => $this->strategy->handleCallback(['code' => 'local-code', 'state' => $request->state]))
    ->toThrow(OAuthStateException::class);
  expect($this->provider->exchangeCalls)->toBe(0)->and($this->provider->profileCalls)->toBe(0);
});

it('rejects callback replay even after the rate window has recovered', function () {
  $request = $this->strategy->beginLogin();
  $this->strategy->handleCallback(['code' => 'local-code', 'state' => $request->state]);
  $this->clock->timestamp = 1010;
  expect(fn () => $this->strategy->handleCallback(['code' => 'local-code', 'state' => $request->state]))
    ->toThrow(OAuthStateException::class);
  expect($this->provider->exchangeCalls)->toBe(1);
});

it('validates and consumes matching state on provider errors', function () {
  $request = $this->strategy->beginLogin();
  expect(fn () => $this->strategy->handleCallback(['error' => 'access_denied', 'state' => $request->state]))
    ->toThrow(OAuthProviderException::class);
  $this->clock->timestamp = 1010;
  expect(fn () => $this->strategy->handleCallback(['error' => 'access_denied', 'state' => $request->state]))
    ->toThrow(OAuthStateException::class);
  expect($this->provider->exchangeCalls)->toBe(0);
});

it('rejects a provider error with no state', function () {
  expect(fn () => $this->strategy->handleCallback(['error' => 'access_denied']))->toThrow(OAuthStateException::class);
  expect($this->provider->exchangeCalls)->toBe(0);
});

it('rejects an unverified client before any provider authorization request', function () {
  $throttle = new SignInThrottle(
    new SqliteSignInAttemptStore($this->directory . '/attempts.sqlite'),
    fn () => SignInClient::createFromServer(['HTTP_X_FORWARDED_FOR' => '192.0.2.1']),
    'missing-connection-tests',
  );
  $strategy = new OAuth2AuthStrategy($this->provider, $this->config, $this->states, signInThrottle: $throttle);
  expect(fn () => $strategy->beginLogin())->toThrow(InvalidArgumentException::class);
  expect($this->provider->authorizationCalls)->toBe(0);
});

it('rejects storage failure before callback exchange and preserves the pending state', function () {
  $request = $this->strategy->beginLogin();
  $store = new class implements SignInAttemptStoreInterface {
    public function consume(string $key, SignInBudget $budget, int $now): SignInDecision
    {
      throw new SignInStoreException('Deliberately unavailable local test store.');
    }
  };
  $throttle = new SignInThrottle($store, fn () => SignInClient::createFromAddress('127.0.0.1'), 'failed-store-tests');
  $strategy = new OAuth2AuthStrategy($this->provider, $this->config, $this->states, signInThrottle: $throttle);
  expect(fn () => $strategy->handleCallback(['code' => 'local-code', 'state' => $request->state]))
    ->toThrow(SignInStoreException::class);
  expect($this->provider->exchangeCalls)->toBe(0)
    ->and($this->states->consume('github', $request->state))->toBe($request->codeVerifier);
});
