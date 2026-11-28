<?php

declare(strict_types=1);

namespace Assegai\Auth\SignIn;

use InvalidArgumentException;

final readonly class SignInDecision
{
  public function __construct(public bool $allowed, public int $retryAfterSeconds = 0)
  {
    if (($allowed && $retryAfterSeconds !== 0) || (!$allowed && $retryAfterSeconds < 1)) {
      throw new InvalidArgumentException('A denied sign-in attempt requires a positive retry delay.');
    }
  }
}
