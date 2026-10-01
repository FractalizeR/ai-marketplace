<?php

namespace App\GQL\Query;

use App\GQL\Base\GqlResolver;
use GraphQL\Type\Definition\ResolveInfo;

final class OrderListQuery extends GqlResolver
{
    public function resolve($root, array $args, $context, ResolveInfo $info)
    {
        return [];
    }
}
