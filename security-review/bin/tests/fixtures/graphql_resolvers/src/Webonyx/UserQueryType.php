<?php

namespace Acme\Webonyx;

use GraphQL\Type\Definition\ObjectType;
use GraphQL\Type\Definition\ResolveInfo;

final class UserQueryType extends ObjectType
{
    public function resolve(
        mixed $root,
        array $args,
        mixed $context,
        ResolveInfo $info,
    ): array {
        return [];
    }
}
