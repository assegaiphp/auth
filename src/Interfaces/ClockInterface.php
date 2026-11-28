<?php

declare(strict_types=1);

namespace Assegai\Auth\Interfaces;

interface ClockInterface
{
  /** Returns the current Unix timestamp in seconds. */
  public function now(): int;
}
