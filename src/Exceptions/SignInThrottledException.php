<?php

declare(strict_types=1);

namespace Assegai\Auth\Exceptions;

use InvalidArgumentException;

class SignInThrottledException extends AuthException
{
  public function __construct(public readonly int $retryAfterSeconds)
  {
    if ($retryAfterSeconds < 1) {
      throw new InvalidArgumentException('A throttled sign-in requires a positive retry delay.');
    }

    parent::__construct('Too many sign-in attempts.', 429);
  }
}
