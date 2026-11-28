<?php

namespace Assegai\Auth\Interfaces;

interface OAuthStateStoreInterface
{
  /** Store a state and its PKCE verifier with a bounded lifetime. */
  public function store(string $provider, string $state, ?string $codeVerifier = null): void;

  /**
   * Atomically consume a matching, unexpired state once.
   * Return its original verifier, '' for a valid non-PKCE state, or null for
   * a missing, mismatched, expired or previously consumed state.
   */
  public function consume(string $provider, string $state): ?string;
}
