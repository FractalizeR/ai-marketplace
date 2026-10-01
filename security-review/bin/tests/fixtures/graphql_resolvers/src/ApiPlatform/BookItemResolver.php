<?php

namespace Acme\ApiPlatform;

use ApiPlatform\GraphQl\Resolver\QueryItemResolverInterface;

final class BookItemResolver implements QueryItemResolverInterface
{
    public function __invoke(?object $item, array $context): object
    {
        return $item;
    }
}
