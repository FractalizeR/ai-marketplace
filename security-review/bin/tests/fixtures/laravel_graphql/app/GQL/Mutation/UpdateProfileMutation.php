<?php

namespace App\GQL\Mutation;

use App\GQL\Base\GqlResolver;
use App\Models\User;
use GraphQL\Type\Definition\ResolveInfo;

final class UpdateProfileMutation extends GqlResolver
{
    public function resolve($root, array $args, $context, ResolveInfo $info)
    {
        $user = User::query()->find($args['id']);
        $user->fill($args['input'])->save();

        return $user;
    }
}
