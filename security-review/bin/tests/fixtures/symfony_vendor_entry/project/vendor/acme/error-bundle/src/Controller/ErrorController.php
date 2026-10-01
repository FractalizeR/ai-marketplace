<?php

namespace Acme\ErrorBundle\Controller;

use Symfony\Component\HttpFoundation\Response;

final class ErrorController
{
    public function show(\Throwable $exception): Response
    {
        return new Response($exception->getMessage(), 500);
    }
}
