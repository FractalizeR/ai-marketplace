<?php

namespace Acme\ApiPlatform;

use ApiPlatform\GraphQl\Resolver\Factory\ResolverFactoryInterface;

final class ResolverFactoryAware
{
    public function __construct(private ResolverFactoryInterface $factory)
    {
    }
}
