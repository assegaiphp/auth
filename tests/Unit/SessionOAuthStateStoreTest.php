<?php

use Assegai\Auth\OAuth\State\SessionOAuthStateStore;
use Tests\Support\MutableClock;

beforeEach(function (): void {
  if (session_status() === PHP_SESSION_ACTIVE) {
    $_SESSION = [];
    session_destroy();
  }

  $_SESSION = [];
});

afterEach(function (): void {
  if (session_status() === PHP_SESSION_ACTIVE) {
    $_SESSION = [];
    session_destroy();
  }

  $_SESSION = [];
});

it('stores and consumes state once', function () {
  $store = new SessionOAuthStateStore();
  $store->store('github', 'state-123', 'verifier-123');

  expect($store->consume('github', 'state-123'))->toBe('verifier-123')
    ->and($store->consume('github', 'state-123'))->toBeNull();
});

it('returns an empty verifier sentinel for a valid non-pkce state', function () {
  $store = new SessionOAuthStateStore();
  $store->store('github', 'state-123');

  expect($store->consume('github', 'state-123'))->toBe('')
    ->and($store->consume('github', 'state-123'))->toBeNull();
});

it('returns null for an invalid state', function () {
  $store = new SessionOAuthStateStore();
  $store->store('github', 'state-123', 'verifier-123');

  expect($store->consume('github', 'wrong-state'))->toBeNull();
});

it('preserves matching state after a wrong state or provider', function () {
  $store = new SessionOAuthStateStore(clock: new MutableClock());
  $store->store('github', 'expected', 'original-verifier');

  expect($store->consume('github', 'wrong'))->toBeNull()
    ->and($store->consume('other-provider', 'expected'))->toBeNull()
    ->and($store->consume('github', 'expected'))->toBe('original-verifier')
    ->and($store->consume('github', 'expected'))->toBeNull();
});

it('accepts state just before expiry and rejects it at the exact boundary', function () {
  $clock = new MutableClock();
  $store = new SessionOAuthStateStore(lifetimeSeconds: 30, clock: $clock);
  $store->store('github', 'first', 'verifier-one');
  $clock->timestamp = 1029;
  expect($store->consume('github', 'first'))->toBe('verifier-one');

  $store->store('github', 'second', 'verifier-two');
  $_SESSION['unrelated'] = 'preserved';
  $clock->timestamp = 1059;
  expect($store->consume('github', 'second'))->toBeNull()
    ->and($store->consume('github', 'second'))->toBeNull()
    ->and($_SESSION['unrelated'])->toBe('preserved')
    ->and($_SESSION['__assegai_oauth_state'])->not->toHaveKey('github');
});

it('applies the default five minute lifetime', function () {
  $clock = new MutableClock();
  $store = new SessionOAuthStateStore(clock: $clock);
  $store->store('github', 'state', 'verifier');
  $clock->timestamp += 300;
  expect($store->consume('github', 'state'))->toBeNull();
});

it('rejects a legacy record without a bounded lifetime', function () {
  $store = new SessionOAuthStateStore(clock: new MutableClock());
  $store->store('github', 'state', 'verifier');
  unset($_SESSION['__assegai_oauth_state']['github']['expires_at']);
  expect($store->consume('github', 'state'))->toBeNull();
});

it('rejects state if the clock moves before its issue time', function () {
  $clock = new MutableClock();
  $store = new SessionOAuthStateStore(clock: $clock);
  $store->store('github', 'state', 'verifier');
  $clock->timestamp--;
  expect($store->consume('github', 'state'))->toBeNull();
});

it('bounds the configured state lifetime', function (int $lifetime) {
  expect(fn () => new SessionOAuthStateStore(lifetimeSeconds: $lifetime))->toThrow(InvalidArgumentException::class);
})->with([-1, 0, 901]);

it('preserves pseudo-session recovery from a malformed global value', function () {
  $store = new class(clock: new MutableClock()) extends SessionOAuthStateStore {
    protected function shouldUsePseudoSession(): bool
    {
      return true;
    }
  };
  $_SESSION = 'malformed';
  $store->store('github', 'state', 'verifier');
  expect($store->consume('github', 'state'))->toBe('verifier');
});

it('preserves subclasses whose existing constructor does not call a parent constructor', function () {
  $store = new class extends SessionOAuthStateStore {
    public function __construct()
    {
    }
  };
  $store->store('github', 'state', 'verifier');
  expect($store->consume('github', 'state'))->toBe('verifier');
});

it('rejects a malformed stored verifier and consumes its matching state', function () {
  $store = new SessionOAuthStateStore(clock: new MutableClock());
  $store->store('github', 'state', 'verifier');
  $_SESSION['__assegai_oauth_state']['github']['code_verifier'] = [];
  expect($store->consume('github', 'state'))->toBeNull()
    ->and($_SESSION['__assegai_oauth_state'])->not->toHaveKey('github');
});
