<?php

namespace Acme\Tests\Fake;

use GraphQL\Type\Definition\ResolveInfo;

final class TestOnlyResolver
{
    public function resolve($root, array $args, $context, ResolveInfo $info)
    {
        return null;
    }
}
