<?php

declare(strict_types=1);

namespace Assegai\Auth\SignIn;

use InvalidArgumentException;

final readonly class SignInBudget
{
  public function __construct(public int $attempts, public int $windowSeconds)
  {
    if ($attempts < 1 || $attempts > 100000 || $windowSeconds < 1 || $windowSeconds > 86400) {
      throw new InvalidArgumentException('A sign-in budget requires 1–100000 attempts over 1–86400 seconds.');
    }
  }
}
