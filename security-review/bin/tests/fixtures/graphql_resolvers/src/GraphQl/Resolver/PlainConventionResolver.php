<?php

namespace Acme\GraphQl\Resolver;

final class PlainConventionResolver
{
    public function __invoke(array $args): array
    {
        return $args;
    }
}
