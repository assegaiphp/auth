<?php

declare(strict_types=1);

use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\Stores\SqliteSignInAttemptStore;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

if (PHP_SAPI !== 'cli' || count($argv) !== 2) {
  exit(1);
}
$store = new SqliteSignInAttemptStore($argv[1], busyTimeoutMilliseconds: 5000);
if (fgets(STDIN) !== "go\n") {
  exit(2);
}
$allowed = $denied = 0;
for ($attempt = 0; $attempt < 4; $attempt++) {
  if ($store->consume(hash('sha256', 'concurrent-client'), new SignInBudget(5, 10), 1000)->allowed) {
    $allowed++;
  } else {
    $denied++;
  }
}
echo json_encode(['allowed' => $allowed, 'denied' => $denied], JSON_THROW_ON_ERROR), "\n";
