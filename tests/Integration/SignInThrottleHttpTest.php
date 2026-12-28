<?php

use Assegai\Auth\Exceptions\SignInThrottledException;
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInClient;
use Assegai\Auth\SignIn\SignInStage;
use Assegai\Auth\SignIn\SignInThrottle;
use Assegai\Auth\SignIn\Stores\SqliteSignInAttemptStore;
use Assegai\Core\Http\Requests\Request;
use Assegai\Core\Http\Requests\RuntimeRequestContext;
use Assegai\Core\Runtimes\RuntimeContext;
use Tests\Support\MutableClock;

it('emits HTTP 429 and Retry-After for both sign-in endpoints without trusting forwarded headers', function () {
  $coreAutoload = getenv('ASSEGAI_AUTH_CORE_AUTOLOAD');
  if (!is_string($coreAutoload) || !is_file($coreAutoload)) {
    test()->markTestSkipped('Supply ASSEGAI_AUTH_CORE_AUTOLOAD for the optional Core HTTP integration.');
  }
  $directory = sys_get_temp_dir() . '/auth-http-test-' . bin2hex(random_bytes(8));
  mkdir($directory, 0700);
  mkdir($directory . '/sessions', 0700);
  $process = null;
  $listener = null;
  try {
    $listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    expect(is_resource($listener))->toBeTrue($error);
    $address = stream_socket_get_name($listener, false);
    fclose($listener);
    $listener = null;
    $environment = getenv();
    $environment['ASSEGAI_AUTH_CORE_AUTOLOAD'] = $coreAutoload;
    $environment['ASSEGAI_AUTH_TEST_BUDGET_DB'] = $directory . '/attempts.sqlite';
    $process = proc_open([PHP_BINARY, '-d', 'memory_limit=128M', '-d', 'max_execution_time=15',
      '-d', 'session.save_path=' . $directory . '/sessions', '-S', $address, __DIR__ . '/../Support/http-sign-in-router.php'],
      [0 => ['pipe', 'r'], 1 => ['file', $directory . '/server.log', 'a'], 2 => ['file', $directory . '/server.log', 'a']],
      $pipes, dirname(__DIR__, 2), $environment);
    expect(is_resource($process))->toBeTrue();
    fclose($pipes[0]);

    $fetch = static function (string $path, string $forwarded = '') use ($address, $directory): array {
      $client = curl_init('http://' . $address . $path);
      $headers = [];
      curl_setopt_array($client, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT_MS => 300, CURLOPT_TIMEOUT => 3,
        CURLOPT_COOKIEFILE => $directory . '/cookies.txt', CURLOPT_COOKIEJAR => $directory . '/cookies.txt',
        CURLOPT_HTTPHEADER => ['X-Forwarded-For: ' . $forwarded],
        CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$headers): int {
          if (str_contains($line, ':')) {
            [$name, $value] = explode(':', $line, 2);
            $headers[strtolower(trim($name))] = trim($value);
          }
          return strlen($line);
        }]);
      $body = curl_exec($client);
      $status = curl_getinfo($client, CURLINFO_RESPONSE_CODE);
      unset($client);
      return [$status, $headers, $body];
    };

    $ready = false;
    for ($attempt = 0; $attempt < 30; $attempt++) {
      if ($fetch('/ready')[0] === 200) {
        $ready = true;
        break;
      }
      usleep(50000);
    }
    expect($ready)->toBeTrue(file_get_contents($directory . '/server.log'));
    [$status, , $body] = $fetch('/start', '192.0.2.1');
    expect($status)->toBe(200);
    $state = json_decode($body, true, flags: JSON_THROW_ON_ERROR)['state'];
    [$status, $headers, $body] = $fetch('/start', '192.0.2.2');
    expect($status)->toBe(429)
      ->and($headers['retry-after'])->toBe('10')
      ->and($headers['cache-control'])->toBe('no-store')
      ->and(json_decode($body, true, flags: JSON_THROW_ON_ERROR)['statusCode'])->toBe(429);
    [$status, , $body] = $fetch('/callback?code=local-only&state=' . rawurlencode($state), '192.0.2.3');
    expect($status)->toBe(200)->and(json_decode($body, true, flags: JSON_THROW_ON_ERROR)['providerId'])->toBe('42');
    [$status, $headers] = $fetch('/callback?code=local-only&state=' . rawurlencode($state), '192.0.2.4');
    expect($status)->toBe(429)->and($headers['retry-after'])->toBe('10');
  } finally {
    if (is_resource($listener)) {
      fclose($listener);
    }
    if (is_resource($process)) {
      proc_terminate($process);
      proc_close($process);
    }
    foreach (scandir($directory . '/sessions') as $file) {
      if ($file !== '.' && $file !== '..') {
        unlink($directory . '/sessions/' . $file);
      }
    }
    rmdir($directory . '/sessions');
    foreach (scandir($directory) as $file) {
      if ($file !== '.' && $file !== '..') {
        unlink($directory . '/' . $file);
      }
    }
    rmdir($directory);
  }
});

it('resolves each Core request peer in a reused throttle and rejects missing transport metadata', function () {
  $coreAutoload = getenv('ASSEGAI_AUTH_CORE_AUTOLOAD');
  if (!is_string($coreAutoload) || !is_file($coreAutoload)) {
    test()->markTestSkipped('Supply ASSEGAI_AUTH_CORE_AUTOLOAD for the optional Core integration.');
  }
  $coreLoader = require_once $coreAutoload;
  if ($coreLoader instanceof \Composer\Autoload\ClassLoader) {
    // Keep Auth's locked test dependencies ahead of the optional Core installation.
    $coreLoader->unregister();
    $coreLoader->register(prepend: false);
  }
  $directory = sys_get_temp_dir() . '/auth-context-test-' . bin2hex(random_bytes(8));
  mkdir($directory, 0700);
  $previous = RuntimeContext::get(Request::class);
  try {
    $store = new SqliteSignInAttemptStore($directory . '/attempts.sqlite');
    $throttle = new SignInThrottle(
      store: $store,
      clientResolver: static fn () => SignInClient::createFromAddress(
        Request::resolveCurrent()->getConnectionAddress()
          ?? throw new RuntimeException('Missing connection address.'),
      ),
      scope: 'core-request-test',
      initiation: new SignInBudget(1, 10),
      clock: new MutableClock(),
    );
    $bind = static function (array $metadata): void {
      $request = Request::createFromRuntimeContext(
        new RuntimeRequestContext(server: $metadata + [
          'HTTP_HOST' => 'example.test', 'REQUEST_URI' => '/auth/start', 'REQUEST_METHOD' => 'GET',
          'HTTP_X_FORWARDED_FOR' => '198.51.100.10',
        ]),
      );
      RuntimeContext::set(Request::class, $request);
    };
    $enforce = fn () => $throttle->enforce(SignInStage::Initiation, 'github');
    $bind(['REMOTE_ADDR' => '192.0.2.1']);
    $enforce();
    expect($enforce)->toThrow(SignInThrottledException::class);
    $bind(['REMOTE_ADDR' => '192.0.2.2']);
    $enforce();
    expect($enforce)->toThrow(SignInThrottledException::class);
    $bind([]);
    expect($enforce)->toThrow(RuntimeException::class, 'Missing connection address.');
    $bind(['REMOTE_ADDR' => 'invalid']);
    expect($enforce)->toThrow(RuntimeException::class, 'Missing connection address.');
    $bind(['REMOTE_ADDR' => '192.0.2.1']);
    expect($enforce)->toThrow(SignInThrottledException::class);
  } finally {
    if ($previous === null) {
      RuntimeContext::forget(Request::class);
    } else {
      RuntimeContext::set(Request::class, $previous);
    }
    unset($enforce, $throttle, $store);
    foreach (scandir($directory) as $file) {
      if ($file !== '.' && $file !== '..') {
        unlink($directory . '/' . $file);
      }
    }
    rmdir($directory);
  }
});
