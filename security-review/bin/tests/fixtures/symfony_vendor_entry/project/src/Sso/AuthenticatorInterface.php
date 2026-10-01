<?php

namespace App\Sso;

interface AuthenticatorInterface
{
    public function login(string $ticket): bool;
}
