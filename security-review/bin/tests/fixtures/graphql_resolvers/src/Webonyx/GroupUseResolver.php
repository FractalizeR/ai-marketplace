<?php

namespace Acme\Webonyx;

use GraphQL\Type\Definition\{ObjectType, ResolveInfo};

final class GroupUseResolver extends ObjectType
{
    public function resolveOrder($root, array $args, $context, ResolveInfo $info): ?array
    {
        return null;
    }
}
