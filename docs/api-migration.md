# API method migration

The 0.11.x release line introduces these verb-led method names. Existing names
remain available through 0.12.x and are scheduled for removal in **0.13.0**.

| Deprecated API | Replacement |
| --- | --- |
| `SignInClient::fromServer()` | `SignInClient::createFromServer()` |
| `SignInClient::fromAddress()` | `SignInClient::createFromAddress()` |
| `GitHubOAuthProvider::defaultConfig()` | `GitHubOAuthProvider::createDefaultConfig()` |
| `SystemClock::now()` | `SystemClock::getCurrentTimestamp()` |
| `ClockInterface::now()` | `TimestampClockInterface::getCurrentTimestamp()` |
| `JwtAuthStrategy::audienceMatches()` (protected) | `JwtAuthStrategy::matchesAudience()` |

Update calls to the replacement names. Arguments, validation and return values
are preserved. Existing GitHub factory and JWT predicate overrides continue to
participate when the replacement entry points are called during this period.
Migrate subclass overrides to the replacement names before 0.13.0.

Custom clocks should implement `Assegai\Auth\Interfaces\TimestampClockInterface`
and provide `public function getCurrentTimestamp(): int`, returning Unix seconds.
Both `SessionOAuthStateStore` and `SignInThrottle` accept that contract. Existing
clocks implementing only `ClockInterface::now()` remain accepted through 0.12.x;
the internal compatibility adapter is also scheduled for removal in 0.13.0.

`SystemClock` implements both contracts during the transition. PHP magic methods
and methods required by external interfaces retain their contract names.
