<?php

use Assegai\Auth\Exceptions\SignInStoreException;
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\Stores\SqliteSignInAttemptStore;

beforeEach(function (): void {
  $this->directory = sys_get_temp_dir() . '/auth-budget-test-' . bin2hex(random_bytes(8));
  mkdir($this->directory, 0700);
  $this->database = $this->directory . '/attempts.sqlite';
});

afterEach(function (): void {
  unset($this->store);
  foreach (['attempts.sqlite', 'attempts.sqlite-journal', 'attempts.sqlite-wal', 'attempts.sqlite-shm'] as $file) {
    if (is_file($this->directory . '/' . $file)) {
      unlink($this->directory . '/' . $file);
    }
  }
  rmdir($this->directory);
});

it('shares allowed and denied budgets across independent connections and recovers at the boundary', function () {
  $first = new SqliteSignInAttemptStore($this->database);
  $second = new SqliteSignInAttemptStore($this->database);
  $key = hash('sha256', 'client');
  $budget = new SignInBudget(2, 10);

  expect($first->consume($key, $budget, 1000)->allowed)->toBeTrue()
    ->and($second->consume($key, $budget, 1001)->allowed)->toBeTrue()
    ->and($first->consume($key, $budget, 1004)->retryAfterSeconds)->toBe(6)
    ->and($second->consume($key, $budget, 1009)->allowed)->toBeFalse()
    ->and($second->consume($key, $budget, 1010)->allowed)->toBeTrue();
});

it('bounds retained buckets and reclaims expired storage', function () {
  $store = new SqliteSignInAttemptStore($this->database, maxBuckets: 1);
  $budget = new SignInBudget(1, 10);
  $store->consume(hash('sha256', 'first'), $budget, 1000);
  expect(fn () => $store->consume(hash('sha256', 'second'), $budget, 1000))->toThrow(SignInStoreException::class);
  expect($store->consume(hash('sha256', 'second'), $budget, 1010)->allowed)->toBeTrue();
});

it('fails closed on a locked store and retains the original budget', function () {
  $store = new SqliteSignInAttemptStore($this->database, busyTimeoutMilliseconds: 10);
  $connection = new PDO('sqlite:' . $this->database);
  $connection->exec('BEGIN IMMEDIATE');
  try {
    expect(fn () => $store->consume(hash('sha256', 'client'), new SignInBudget(1, 10), 1000))
      ->toThrow(SignInStoreException::class);
  } finally {
    $connection->exec('ROLLBACK');
  }
  expect($store->consume(hash('sha256', 'client'), new SignInBudget(1, 10), 1000)->allowed)->toBeTrue()
    ->and($store->consume(hash('sha256', 'client'), new SignInBudget(1, 10), 1000)->allowed)->toBeFalse();
});

it('rejects ephemeral and malformed storage paths', function (string $path) {
  expect(fn () => new SqliteSignInAttemptStore($path))->toThrow(InvalidArgumentException::class);
})->with([':memory:', 'relative.sqlite', 'file:test?mode=memory']);

it('spends at most the configured budget across concurrent PHP workers', function () {
  new SqliteSignInAttemptStore($this->database);
  $workers = [];
  try {
    for ($index = 0; $index < 4; $index++) {
      $process = proc_open([PHP_BINARY, '-d', 'memory_limit=64M', '-d', 'max_execution_time=10',
        __DIR__ . '/../Support/sign-in-budget-worker.php', $this->database],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
      expect(is_resource($process))->toBeTrue();
      stream_set_timeout($pipes[1], 15);
      $workers[] = [$process, $pipes];
    }
    foreach ($workers as [, $pipes]) {
      fwrite($pipes[0], "go\n");
      fclose($pipes[0]);
    }
    $allowed = $denied = 0;
    foreach ($workers as [$process, $pipes]) {
      $output = stream_get_contents($pipes[1]);
      $errors = stream_get_contents($pipes[2]);
      fclose($pipes[1]);
      fclose($pipes[2]);
      expect(proc_close($process))->toBe(0, $errors);
      $result = json_decode($output, true, flags: JSON_THROW_ON_ERROR);
      $allowed += $result['allowed'];
      $denied += $result['denied'];
    }
    $workers = [];
    expect($allowed)->toBe(5)->and($denied)->toBe(11);
  } finally {
    foreach ($workers as [$process, $pipes]) {
      foreach ($pipes as $pipe) {
        if (is_resource($pipe)) {
          fclose($pipe);
        }
      }
      if (is_resource($process)) {
        proc_terminate($process);
        proc_close($process);
      }
    }
  }
});
