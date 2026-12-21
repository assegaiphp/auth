<?php

declare(strict_types=1);

namespace Assegai\Auth\Interfaces;

/**
 * @deprecated Since 0.11.x. Implement TimestampClockInterface instead;
 * retained through 0.12.x, removed in 0.13.0.
 */
interface ClockInterface
{
  /**
   * Returns the current Unix timestamp in seconds.
   * @deprecated Since 0.11.x. Use TimestampClockInterface::getCurrentTimestamp();
   * retained through 0.12.x, removed in 0.13.0.
   */
  public function now(): int;
}
