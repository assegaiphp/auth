<?php

declare(strict_types=1);

use Assegai\Auth\Bridge\Core\SignInThrottleFilter;
use Assegai\Auth\Exceptions\OAuthException;
use Assegai\Auth\Exceptions\SignInThrottledException;
use Assegai\Auth\OAuth\OAuth2AuthStrategy;
use Assegai\Auth\OAuth\OAuthProviderConfig;
use Assegai\Auth\OAuth\State\SessionOAuthStateStore;
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInClient;
use Assegai\Auth\SignIn\SignInThrottle;
use Assegai\Auth\SignIn\Stores\SqliteSignInAttemptStore;
use Assegai\Core\ArgumentsHost;
use Assegai\Core\Http\Requests\Request;
use Assegai\Core\Http\Responses\Emitters\PhpResponseEmitter;
use Assegai\Core\Http\Responses\Response;
use Assegai\Core\Runtimes\RuntimeContext;
use Tests\Support\CountingOAuthProvider;
use Tests\Support\MutableClock;

if (PHP_SAPI !== 'cli-server') {
  exit(1);
}
require dirname(__DIR__, 2) . '/vendor/autoload.php';
require __DIR__ . '/CountingOAuthProvider.php';
require __DIR__ . '/MutableClock.php';
$coreAutoload = getenv('ASSEGAI_AUTH_CORE_AUTOLOAD');
if (!is_string($coreAutoload) || !is_file($coreAutoload)) {
  http_response_code(500);
  exit;
}
$coreLoader = require $coreAutoload;
$coreLoader->unregister();
$coreLoader->register(prepend: false);

header('Content-Type: application/json');
if ($_SERVER['REQUEST_URI'] === '/ready') {
  echo '{"ready":true}';
  return;
}

$clock = new MutableClock();
RuntimeContext::set(Request::class, Request::createFromGlobals());
$throttle = new SignInThrottle(
  store: new SqliteSignInAttemptStore((string) getenv('ASSEGAI_AUTH_TEST_BUDGET_DB')),
  clientResolver: static fn () => SignInClient::createFromAddress(
    Request::resolveCurrent()->getConnectionAddress() ?? throw new RuntimeException('Missing connection address.'),
  ),
  scope: 'native-http-test',
  initiation: new SignInBudget(1, 10),
  callback: new SignInBudget(1, 10),
  clock: $clock,
);
$strategy = new OAuth2AuthStrategy(
  provider: new CountingOAuthProvider(),
  config: new OAuthProviderConfig('local', 'unused-local', 'http://127.0.0.1/callback', 'https://example.test/authorize', 'https://example.test/token', 'https://example.test/profile'),
  stateStore: new SessionOAuthStateStore(clock: $clock),
  signInThrottle: $throttle,
);

try {
  if (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) === '/start') {
    $request = $strategy->beginLogin();
    echo json_encode(['state' => $request->state], JSON_THROW_ON_ERROR);
  } else {
    $result = $strategy->handleCallback($_GET);
    echo json_encode(['providerId' => $result->profile->providerId], JSON_THROW_ON_ERROR);
  }
} catch (SignInThrottledException $error) {
  $response = Response::create();
  RuntimeContext::set(Response::class, $response);
  (new SignInThrottleFilter())->catch($error, new ArgumentsHost());
  (new PhpResponseEmitter())->emit((string) $response, $response);
} catch (OAuthException) {
  http_response_code(401);
  echo '{"error":"invalid callback"}';
}
