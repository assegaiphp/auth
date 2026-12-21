<?php

namespace Assegai\Auth\OAuth\State;

use Assegai\Auth\Exceptions\OAuthException;
use Assegai\Auth\Interfaces\ClockInterface;
use Assegai\Auth\Interfaces\TimestampClockInterface;
use Assegai\Auth\Support\LegacyClockAdapter;
use Assegai\Auth\Interfaces\OAuthStateStoreInterface;
use Assegai\Auth\Support\SystemClock;
use InvalidArgumentException;

class SessionOAuthStateStore implements OAuthStateStoreInterface
{
  private const string SESSION_KEY = '__assegai_oauth_state';
  public const int MAX_LIFETIME_SECONDS = 900;
  private int $lifetimeSeconds = 300;
  private ?TimestampClockInterface $clock = null;

  public function __construct(
    int $lifetimeSeconds = 300,
    ClockInterface|TimestampClockInterface $clock = new SystemClock(),
  )
  {
    if ($lifetimeSeconds < 1 || $lifetimeSeconds > self::MAX_LIFETIME_SECONDS) {
      throw new InvalidArgumentException('OAuth state lifetime must be between 1 and 900 seconds.');
    }
    $this->lifetimeSeconds = $lifetimeSeconds;
    $this->clock = $clock instanceof TimestampClockInterface ? $clock : new LegacyClockAdapter($clock);
  }

  public function store(string $provider, string $state, ?string $codeVerifier = null): void
  {
    $this->ensureSessionStarted();
    $now = ($this->clock ?? new SystemClock())->getCurrentTimestamp();

    if ($now < 0 || $now > PHP_INT_MAX - $this->lifetimeSeconds) {
      throw new OAuthException('Invalid clock for OAuth state handling.');
    }

    if (!isset($_SESSION[self::SESSION_KEY]) || !is_array($_SESSION[self::SESSION_KEY])) {
      $_SESSION[self::SESSION_KEY] = [];
    }

    $_SESSION[self::SESSION_KEY][$provider] = [
      'state' => $state,
      'code_verifier' => $codeVerifier,
      'issued_at' => $now,
      'expires_at' => $now + $this->lifetimeSeconds,
    ];
  }

  public function consume(string $provider, string $state): ?string
  {
    $this->ensureSessionStarted();

    $stored = $_SESSION[self::SESSION_KEY][$provider] ?? null;

    if (!is_array($stored)) {
      return null;
    }

    $issuedAt = $stored['issued_at'] ?? null;
    $expiresAt = $stored['expires_at'] ?? null;
    $now = ($this->clock ?? new SystemClock())->getCurrentTimestamp();

    if (!is_int($issuedAt) || !is_int($expiresAt) || $issuedAt < 0
      || $expiresAt <= $issuedAt || $expiresAt - $issuedAt > self::MAX_LIFETIME_SECONDS
      || $now < $issuedAt || $now >= $expiresAt) {
      unset($_SESSION[self::SESSION_KEY][$provider]);
      return null;
    }

    if (!is_string($stored['state'] ?? null) || !hash_equals($stored['state'], $state)) {
      return null;
    }

    unset($_SESSION[self::SESSION_KEY][$provider]);

    if (!array_key_exists('code_verifier', $stored)) {
      return null;
    }

    if ($stored['code_verifier'] === null) {
      return '';
    }

    return is_string($stored['code_verifier']) ? $stored['code_verifier'] : null;
  }

  protected function ensureSessionStarted(): void
  {
    if (session_status() === PHP_SESSION_ACTIVE) {
      return;
    }

    if ($this->shouldUsePseudoSession()) {
      $_SESSION = $this->normalizePseudoSession($_SESSION ?? null);
      return;
    }

    $this->prepareSessionStorage();

    $sessionOptions = [];

    if (!$this->shouldUseSessionCookies()) {
      $sessionOptions = [
        'use_cookies' => 0,
        'cache_limiter' => '',
      ];
    }

    if (false === session_start($sessionOptions)) {
      throw new OAuthException('Failed to start the session for OAuth state handling.');
    }
  }

  /** @return array<array-key, mixed> */
  private function normalizePseudoSession(mixed $session): array
  {
    return is_array($session) ? $session : [];
  }

  protected function shouldUseSessionCookies(): bool
  {
    return PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg' && !headers_sent();
  }

  protected function shouldUsePseudoSession(): bool
  {
    return (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') && headers_sent();
  }

  /**
   * @throws OAuthException
   */
  protected function prepareSessionStorage(): void
  {
    if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
      return;
    }

    if (session_module_name() !== 'files') {
      return;
    }

    $savePath = sys_get_temp_dir() . '/assegaiphp-auth-sessions';

    if (!is_dir($savePath) && !mkdir($savePath, 0777, true) && !is_dir($savePath)) {
      throw new OAuthException('Failed to prepare the session storage directory.');
    }

    if (false === session_save_path($savePath)) {
      throw new OAuthException('Failed to configure the session storage directory.');
    }
  }
}
