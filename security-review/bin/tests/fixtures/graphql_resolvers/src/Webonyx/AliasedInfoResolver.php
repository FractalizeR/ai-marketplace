<?php

namespace Acme\Webonyx;

use GraphQL\Type\Definition\ResolveInfo as Info;

final class AliasedInfoResolver
{
    public function handle($root, array $args, $context, Info $info): string
    {
        return 'synthetic';
    }
}
