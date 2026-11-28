<?php

declare(strict_types=1);

namespace Tests\Support;

use Assegai\Auth\Interfaces\OAuthProviderInterface;
use Assegai\Auth\OAuth\OAuthProviderConfig;
use Assegai\Auth\OAuth\ValueObjects\OAuthTokenResponse;
use Assegai\Auth\OAuth\ValueObjects\OAuthUserProfile;

final class CountingOAuthProvider implements OAuthProviderInterface
{
  public int $authorizationCalls = 0;
  public int $exchangeCalls = 0;
  public int $profileCalls = 0;
  public ?string $challenge = null;
  public ?string $verifier = null;
  public string $challengeMethod = '';

  public function getName(): string
  {
    return 'github';
  }

  public function buildAuthorizationUrl(OAuthProviderConfig $config, string $state, ?string $codeChallenge = null, string $codeChallengeMethod = 'S256'): string
  {
    $this->authorizationCalls++;
    $this->challenge = $codeChallenge;
    $this->challengeMethod = $codeChallengeMethod;
    return 'https://example.test/authorize?state=' . rawurlencode($state);
  }

  public function exchangeCode(OAuthProviderConfig $config, string $code, ?string $codeVerifier = null): OAuthTokenResponse
  {
    $this->exchangeCalls++;
    $this->verifier = $codeVerifier;
    return new OAuthTokenResponse('local-fake-access-token');
  }

  public function fetchUserProfile(OAuthProviderConfig $config, OAuthTokenResponse $tokens): OAuthUserProfile
  {
    $this->profileCalls++;
    return new OAuthUserProfile(provider: 'github', providerId: '42', name: 'Local Test User');
  }
}
