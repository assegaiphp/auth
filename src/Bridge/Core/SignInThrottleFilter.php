<?php

declare(strict_types=1);

namespace Assegai\Auth\Bridge\Core;

use Assegai\Auth\Exceptions\SignInThrottledException;
use Assegai\Core\ArgumentsHost;
use Assegai\Core\Attributes\Injectable;
use Assegai\Core\Attributes\OnException;
use Assegai\Core\Exceptions\Interfaces\ExceptionFilterInterface;
use Throwable;

/** Apply to HTTP sign-in controllers when using Assegai Core. */
#[OnException(SignInThrottledException::class)]
#[Injectable]
final readonly class SignInThrottleFilter implements ExceptionFilterInterface
{
  public function catch(Throwable $throwable, ArgumentsHost $host): void
  {
    if (!$throwable instanceof SignInThrottledException) {
      throw $throwable;
    }

    $response = $host->switchToHttp()->getResponse();
    $response->reset();
    $response->setStatus(429);
    $response->jsonRaw(['statusCode' => 429, 'message' => 'Too many sign-in attempts.', 'error' => 'Too Many Requests']);
    $response->setHeader('Retry-After', (string) $throwable->retryAfterSeconds);
    $response->setHeader('Cache-Control', 'no-store');
  }
}
