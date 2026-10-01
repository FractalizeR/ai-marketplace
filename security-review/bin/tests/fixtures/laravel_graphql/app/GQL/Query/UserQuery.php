<?php

namespace App\GQL\Query;

use App\GQL\Base\GqlResolver;
use App\Models\User;
use GraphQL\Type\Definition\ResolveInfo;

final class UserQuery extends GqlResolver
{
    public function resolve($root, array $args, $context, ResolveInfo $info)
    {
        return User::query()->find($args['id']);
    }
}
