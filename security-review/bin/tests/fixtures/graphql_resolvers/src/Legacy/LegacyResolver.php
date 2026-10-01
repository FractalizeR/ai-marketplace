<?php

namespace Acme\Legacy;

use GraphQL\Type\Definition\ResolveInfo;

final class LegacyResolver
{
    public function resolve($root, array $args, $context, ResolveInfo $info)
    {
        return null;
    }
}
