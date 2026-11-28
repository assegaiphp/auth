<?php

declare(strict_types=1);

namespace Assegai\Auth\SignIn;

use Assegai\Auth\Exceptions\SignInThrottledException;
use Assegai\Auth\Interfaces\ClockInterface;
use Assegai\Auth\Interfaces\SignInAttemptStoreInterface;
use Assegai\Auth\Support\SystemClock;
use Closure;
use InvalidArgumentException;

final readonly class SignInThrottle
{
  private Closure $clientResolver;

  /** @param callable(): SignInClient $clientResolver Resolves the current request's connection identity each time. */
  public function __construct(
    private SignInAttemptStoreInterface $store,
    callable $clientResolver,
    private string $scope,
    private SignInBudget $initiation = new SignInBudget(10, 60),
    private SignInBudget $callback = new SignInBudget(20, 60),
    private ClockInterface $clock = new SystemClock(),
  )
  {
    if ($scope === '' || strlen($scope) > 128 || preg_match('/[\x00-\x1f\x7f]/', $scope)) {
      throw new InvalidArgumentException('A bounded application sign-in scope is required.');
    }
    $resolver = Closure::fromCallable($clientResolver);
    $this->clientResolver = static fn (): SignInClient => $resolver();
  }

  public function enforce(SignInStage $stage, string $provider): void
  {
    if ($provider === '' || strlen($provider) > 128 || preg_match('/[\x00-\x1f\x7f]/', $provider)) {
      throw new InvalidArgumentException('A bounded provider identity is required.');
    }

    $client = ($this->clientResolver)();
    $key = hash('sha256', serialize([$this->scope, $stage->value, $provider, $client->address]));
    $budget = match ($stage) {
      SignInStage::Initiation => $this->initiation,
      SignInStage::Callback => $this->callback,
    };
    $decision = $this->store->consume($key, $budget, $this->clock->now());
    if (!$decision->allowed) {
      throw new SignInThrottledException($decision->retryAfterSeconds);
    }
  }
}
