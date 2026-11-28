<?php

declare(strict_types=1);

namespace Assegai\Auth\SignIn;

use InvalidArgumentException;

/** Connection identity supplied by the HTTP server, never by a request header. */
final readonly class SignInClient
{
  private function __construct(public string $address)
  {
  }

  /** @param array<string, mixed> $server Trusted per-request server metadata. */
  public static function fromServer(array $server): self
  {
    $address = $server['REMOTE_ADDR'] ?? null;
    if (!is_string($address)) {
      throw new InvalidArgumentException('Sign-in throttling requires the connection remote address.');
    }

    return self::fromAddress($address);
  }

  /** Use the connection address from a trusted request object, not user input. */
  public static function fromAddress(string $address): self
  {
    if (filter_var($address, FILTER_VALIDATE_IP) === false) {
      throw new InvalidArgumentException('The connection remote address must be a valid IP address.');
    }

    $packed = inet_pton($address);
    if ($packed === false) {
      throw new InvalidArgumentException('Invalid connection remote address.');
    }

    // IPv4 and its IPv4-mapped IPv6 representation identify the same peer.
    if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
      $packed = substr($packed, 12);
    }

    $canonical = inet_ntop($packed);
    if ($canonical === false) {
      throw new InvalidArgumentException('Invalid connection remote address.');
    }

    return new self($canonical);
  }
}
