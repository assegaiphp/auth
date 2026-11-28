<?php

declare(strict_types=1);

namespace Assegai\Auth\Support;

use Assegai\Auth\Interfaces\ClockInterface;

final readonly class SystemClock implements ClockInterface
{
  public function now(): int
  {
    return time();
  }
}
