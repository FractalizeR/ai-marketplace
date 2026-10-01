<?php

namespace App\GQL\Base;

use GraphQL\Type\Definition\ResolveInfo;

abstract class GqlResolver
{
    abstract public function resolve($root, array $args, $context, ResolveInfo $info);
}
