<?php

namespace App\Security;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;

abstract class AbstractSignedAuthenticator implements AuthenticatorInterface
{
    public function supports(Request $request): ?bool
    {
        return $request->headers->has('X-Signature');
    }
}
