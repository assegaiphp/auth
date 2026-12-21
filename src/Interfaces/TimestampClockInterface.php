<?php

declare(strict_types=1);

namespace Assegai\Auth\Interfaces;

interface TimestampClockInterface
{
  /** Returns the current Unix timestamp in seconds. */
  public function getCurrentTimestamp(): int;
}
