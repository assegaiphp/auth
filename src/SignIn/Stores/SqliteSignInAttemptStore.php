<?php

declare(strict_types=1);

namespace Assegai\Auth\SignIn\Stores;

use Assegai\Auth\Exceptions\SignInStoreException;
use Assegai\Auth\Interfaces\SignInAttemptStoreInterface;
use Assegai\Auth\SignIn\SignInBudget;
use Assegai\Auth\SignIn\SignInDecision;
use InvalidArgumentException;
use PDO;
use Throwable;

/** An atomic, persistent budget store for PHP workers on one host. Requires PDO SQLite. */
final class SqliteSignInAttemptStore implements SignInAttemptStoreInterface
{
  private readonly PDO $connection;

  public function __construct(
    string $databasePath,
    int $busyTimeoutMilliseconds = 1000,
    private readonly int $maxBuckets = 10000,
  )
  {
    if ((!str_starts_with($databasePath, '/') && preg_match('~\A[A-Za-z]:[\\\\/]~D', $databasePath) !== 1)
      || str_contains($databasePath, "\0") || !is_dir(dirname($databasePath))) {
      throw new InvalidArgumentException('Use an absolute persistent SQLite file path in an existing private directory.');
    }
    if ($busyTimeoutMilliseconds < 1 || $busyTimeoutMilliseconds > 5000 || $maxBuckets < 1 || $maxBuckets > 1000000) {
      throw new InvalidArgumentException('Invalid sign-in store timeout or capacity.');
    }

    try {
      $this->connection = new PDO('sqlite:' . $databasePath, options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
      $this->connection->exec('PRAGMA busy_timeout = ' . $busyTimeoutMilliseconds);
      $this->connection->exec('CREATE TABLE IF NOT EXISTS sign_in_budgets (
        bucket_key TEXT PRIMARY KEY NOT NULL,
        attempts INTEGER NOT NULL CHECK (attempts > 0),
        expires_at INTEGER NOT NULL CHECK (expires_at >= 0)
      )');
      $this->connection->exec('CREATE INDEX IF NOT EXISTS sign_in_budgets_expiry ON sign_in_budgets (expires_at)');
    } catch (Throwable $error) {
      throw new SignInStoreException('Cannot open the persistent sign-in budget store.', previous: $error);
    }
  }

  public function consume(string $key, SignInBudget $budget, int $now): SignInDecision
  {
    if (preg_match('/\A[0-9a-f]{64}\z/D', $key) !== 1 || $now < 0 || $now > PHP_INT_MAX - $budget->windowSeconds) {
      throw new InvalidArgumentException('Invalid sign-in bucket or clock.');
    }

    $transactionOpen = false;
    try {
      // Lock before reading: two workers cannot both spend the last attempt.
      $this->connection->exec('BEGIN IMMEDIATE');
      $transactionOpen = true;
      $prune = $this->connection->prepare('DELETE FROM sign_in_budgets WHERE expires_at <= ?');
      $prune->execute([$now]);

      $select = $this->connection->prepare('SELECT attempts, expires_at FROM sign_in_budgets WHERE bucket_key = ?');
      $select->execute([$key]);
      $row = $select->fetch(PDO::FETCH_ASSOC);
      $select->closeCursor();

      if (is_array($row) && (int) $row['attempts'] >= $budget->attempts) {
        $decision = new SignInDecision(false, max(1, (int) $row['expires_at'] - $now));
      } else {
        if (is_array($row)) {
          $write = $this->connection->prepare('UPDATE sign_in_budgets SET attempts = attempts + 1 WHERE bucket_key = ?');
          $write->execute([$key]);
        } else {
          $countQuery = $this->connection->query('SELECT COUNT(*) FROM sign_in_budgets');
          if ($countQuery === false) {
            throw new SignInStoreException('Cannot read sign-in store capacity.');
          }
          $count = (int) $countQuery->fetchColumn();
          if ($count >= $this->maxBuckets) {
            throw new SignInStoreException('The sign-in budget store has reached its capacity.');
          }
          $write = $this->connection->prepare('INSERT INTO sign_in_budgets (bucket_key, attempts, expires_at) VALUES (?, 1, ?)');
          $write->execute([$key, $now + $budget->windowSeconds]);
        }
        $decision = new SignInDecision(true);
      }

      $this->connection->exec('COMMIT');
      $transactionOpen = false;
      return $decision;
    } catch (Throwable $error) {
      if ($transactionOpen) {
        try {
          $this->connection->exec('ROLLBACK');
        } catch (Throwable) {
          // The original storage failure remains the cause; no attempt is granted.
        }
      }
      throw new SignInStoreException('Cannot reserve a sign-in attempt.', previous: $error);
    }
  }
}
