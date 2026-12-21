<?php

declare(strict_types=1);

namespace Tests\Support;

use Assegai\Auth\Interfaces\TimestampClockInterface;

final class MutableClock implements TimestampClockInterface
{
  public function __construct(public int $timestamp = 1000)
  {
  }

  public function getCurrentTimestamp(): int
  {
    return $this->timestamp;
  }
}
