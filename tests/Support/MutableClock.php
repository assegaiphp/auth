<?php

declare(strict_types=1);

namespace Tests\Support;

use Assegai\Auth\Interfaces\ClockInterface;

final class MutableClock implements ClockInterface
{
  public function __construct(public int $timestamp = 1000)
  {
  }

  public function now(): int
  {
    return $this->timestamp;
  }
}
