<?php

declare(strict_types=1);

namespace Assegai\Auth\SignIn;

enum SignInStage: string
{
  case Initiation = 'initiation';
  case Callback = 'callback';
}
