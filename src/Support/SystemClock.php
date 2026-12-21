<?php

declare(strict_types=1);

namespace Assegai\Auth\Support;

use Assegai\Auth\Interfaces\ClockInterface;
use Assegai\Auth\Interfaces\TimestampClockInterface;

final readonly class SystemClock implements TimestampClockInterface, ClockInterface
{
  public function getCurrentTimestamp(): int
  {
    return time();
  }

  /**
   * @deprecated Since 0.11.x. Use getCurrentTimestamp(); retained through 0.12.x, removed in 0.13.0.
   */
  public function now(): int
  {
    return $this->getCurrentTimestamp();
  }
}
