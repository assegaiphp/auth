<?php

use Assegai\Auth\Interfaces\ClockInterface;
use Assegai\Auth\Interfaces\TimestampClockInterface;
use Assegai\Auth\Interfaces\SignInAttemptStoreInterface;
use Assegai\Auth\OAuth\OAuthProviderConfig;
use Assegai\Auth\OAuth\Providers\GitHubOAuthProvider;
use Assegai\Auth\OAuth\State\SessionOAuthStateStore;
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInClient;
use Assegai\Auth\SignIn\SignInDecision;
use Assegai\Auth\SignIn\SignInStage;
use Assegai\Auth\SignIn\SignInThrottle;
use Assegai\Auth\Strategies\JwtAuthStrategy;
use Assegai\Auth\Support\SystemClock;

it('preserves client factory aliases and their validation', function () {
  expect(SignInClient::fromAddress('::ffff:192.0.2.1'))
    ->toEqual(SignInClient::createFromAddress('192.0.2.1'))
    ->and(SignInClient::fromServer(['REMOTE_ADDR' => '2001:db8::1', 'HTTP_X_FORWARDED_FOR' => '192.0.2.1']))
    ->toEqual(SignInClient::createFromServer(['REMOTE_ADDR' => '2001:db8::1']))
    ->and(fn () => SignInClient::fromAddress('invalid'))->toThrow(InvalidArgumentException::class)
    ->and(fn () => SignInClient::fromServer(['HTTP_X_FORWARDED_FOR' => '192.0.2.1']))->toThrow(InvalidArgumentException::class);
});

it('preserves GitHub config arguments and existing factory overrides', function () {
  $args = ['clientId' => 'id', 'clientSecret' => 'secret', 'redirectUri' => 'https://example.com/callback', 'scopes' => ['user:email']];
  expect(GitHubOAuthProvider::createDefaultConfig(...$args))->toEqual(GitHubOAuthProvider::defaultConfig(...$args));

  $provider = new class extends GitHubOAuthProvider {
    public static function defaultConfig(string $clientId, string $clientSecret, string $redirectUri, array $scopes = ['read:user', 'user:email']): OAuthProviderConfig
    {
      return parent::defaultConfig($clientId, $clientSecret, $redirectUri, ['custom-scope']);
    }
  };
  expect($provider::createDefaultConfig(...$args)->scopes)->toBe(['custom-scope']);
});

it('preserves audience predicate aliases and existing override dispatch', function () {
  $strategy = new class(['secret_key' => str_repeat('x', 64), 'audience' => 'expected']) extends JwtAuthStrategy {
    public function checkOld(mixed $value): bool { return $this->audienceMatches($value); }
    public function checkNew(mixed $value): bool { return $this->matchesAudience($value); }
  };
  foreach (['expected', ['other', 'expected'], 'wrong', null, ['wrong']] as $value) {
    expect($strategy->checkNew($value))->toBe($strategy->checkOld($value));
  }
  $override = new class(['secret_key' => str_repeat('x', 64), 'audience' => 'expected']) extends JwtAuthStrategy {
    protected function audienceMatches(mixed $audienceClaim): bool { return $audienceClaim === 'custom'; }
    public function checkClaims(string $audience): bool { return $this->hasValidRegisteredClaims((object) ['iss' => 'assegaiphp', 'aud' => $audience]); }
  };
  expect($override->checkClaims('custom'))->toBeTrue()
    ->and($override->checkClaims('expected'))->toBeFalse();
});

it('accepts existing now-only clocks and new timestamp-only clocks at both boundaries', function (bool $legacy) {
  $clock = $legacy ? new class implements ClockInterface {
    public int $timestamp = 1000;
    public function now(): int { return $this->timestamp; }
  } : new class implements TimestampClockInterface {
    public int $timestamp = 1000;
    public function getCurrentTimestamp(): int { return $this->timestamp; }
  };
  $store = new class implements SignInAttemptStoreInterface {
    public array $timestamps = [];
    public function consume(string $key, SignInBudget $budget, int $now): SignInDecision
    {
      $this->timestamps[] = $now;
      return new SignInDecision(true);
    }
  };
  $throttle = new SignInThrottle($store, fn () => SignInClient::createFromAddress('127.0.0.1'), 'clock-compatibility', clock: $clock);
  $state = new class(lifetimeSeconds: 30, clock: $clock) extends SessionOAuthStateStore {
    protected function shouldUsePseudoSession(): bool { return true; }
  };
  $original = $_SESSION ?? null;
  try {
    $_SESSION = [];
    $state->store('github', 'state', 'verifier');
    $throttle->enforce(SignInStage::Initiation, 'github');
    $clock->timestamp = 1030;
    expect($state->consume('github', 'state'))->toBeNull();
    $throttle->enforce(SignInStage::Callback, 'github');
    expect($store->timestamps)->toBe([1000, 1030]);
  } finally {
    if ($original === null) { unset($_SESSION); } else { $_SESSION = $original; }
  }
})->with([true, false]);

it('retains both SystemClock entry points with Unix-second values', function () {
  $before = time();
  $clock = new SystemClock();
  $current = $clock->getCurrentTimestamp();
  $legacy = $clock->now();
  expect($clock)->toBeInstanceOf(ClockInterface::class)->toBeInstanceOf(TimestampClockInterface::class)
    ->and($current)->toBeGreaterThanOrEqual($before)
    ->and($legacy)->toBeGreaterThanOrEqual($current)->toBeLessThanOrEqual(time());
});
