<?php

declare(strict_types=1);

namespace Assegai\Auth\Support;

use Assegai\Auth\Interfaces\ClockInterface;
use Assegai\Auth\Interfaces\TimestampClockInterface;

/**
 * @internal Compatibility bridge for application clocks implementing only now().
 * @deprecated Since 0.11.x. Retained through 0.12.x, removed in 0.13.0.
 */
final readonly class LegacyClockAdapter implements TimestampClockInterface
{
  public function __construct(private ClockInterface $clock)
  {
  }

  public function getCurrentTimestamp(): int
  {
    return $this->clock->now();
  }
}
