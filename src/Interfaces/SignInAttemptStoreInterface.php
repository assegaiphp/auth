<?php

declare(strict_types=1);

namespace Assegai\Auth\Interfaces;

use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInDecision;

interface SignInAttemptStoreInterface
{
  /**
   * Atomically reserve one attempt or deny it with the remaining window delay.
   * State must persist across requests/workers sharing this sign-in policy.
   * Storage failures must throw; they must never grant an attempt.
   */
  public function consume(string $key, SignInBudget $budget, int $now): SignInDecision;
}
