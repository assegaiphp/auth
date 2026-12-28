<?php

use Assegai\Auth\Exceptions\SignInThrottledException;
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInClient;
use Assegai\Auth\SignIn\SignInStage;
use Assegai\Auth\SignIn\SignInThrottle;
use Assegai\Auth\SignIn\Stores\SqliteSignInAttemptStore;
use Tests\Support\MutableClock;

it('uses only a valid connection address and ignores arbitrary forwarding headers', function () {
  expect(SignInClient::createFromServer(['REMOTE_ADDR' => '192.0.2.1', 'HTTP_X_FORWARDED_FOR' => '198.51.100.10', 'HTTP_FORWARDED' => 'for=198.51.100.10'])->address)
    ->toBe('192.0.2.1');
  expect(fn () => SignInClient::createFromServer(['HTTP_X_FORWARDED_FOR' => '192.0.2.1']))->toThrow(InvalidArgumentException::class);
});

it('rejects malformed and unverified client address values', function (mixed $address) {
  expect(fn () => SignInClient::createFromServer(['REMOTE_ADDR' => $address]))->toThrow(InvalidArgumentException::class);
})->with(['', 'not-an-ip', '127.0.0.1, 192.0.2.1', '127.0.0.1:80', [['127.0.0.1']], null]);

it('normalizes equivalent IPv6 and IPv4-mapped identities', function () {
  expect(SignInClient::createFromAddress('2001:0db8:0000:0000:0000:0000:0000:0001')->address)->toBe('2001:db8::1')
    ->and(SignInClient::createFromAddress('::ffff:192.0.2.1')->address)->toBe(SignInClient::createFromAddress('192.0.2.1')->address);
});

it('separates provider scope stage and current-request client budgets', function () {
  $directory = sys_get_temp_dir() . '/auth-throttle-test-' . bin2hex(random_bytes(8));
  mkdir($directory, 0700);
  try {
    $store = new SqliteSignInAttemptStore($directory . '/attempts.sqlite');
    $clock = new MutableClock();
    $address = '192.0.2.1';
    $resolver = function () use (&$address) { return SignInClient::createFromAddress($address); };
    $first = new SignInThrottle($store, $resolver, 'first-app', new SignInBudget(1, 10), new SignInBudget(1, 10), $clock);
    $first->enforce(SignInStage::Initiation, 'github');
    expect(fn () => $first->enforce(SignInStage::Initiation, 'github'))->toThrow(SignInThrottledException::class);
    $first->enforce(SignInStage::Callback, 'github');
    $first->enforce(SignInStage::Initiation, 'other-provider');
    $second = new SignInThrottle($store, $resolver, 'second-app', new SignInBudget(1, 10), clock: $clock);
    $second->enforce(SignInStage::Initiation, 'github');
    $address = '192.0.2.2';
    $first->enforce(SignInStage::Initiation, 'github');
    $address = '192.0.2.1';
    $clock->timestamp = 1010;
    $first->enforce(SignInStage::Initiation, 'github');
    expect(true)->toBeTrue();
  } finally {
    unset($first, $second, $store);
    foreach (['attempts.sqlite', 'attempts.sqlite-journal'] as $name) {
      if (is_file($directory . '/' . $name)) {
        unlink($directory . '/' . $name);
      }
    }
    rmdir($directory);
  }
});
