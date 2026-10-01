<?php

namespace App\Sso;

final class TicketAuthenticator implements AuthenticatorInterface
{
    public function login(string $ticket): bool
    {
        return $ticket !== '';
    }
}
