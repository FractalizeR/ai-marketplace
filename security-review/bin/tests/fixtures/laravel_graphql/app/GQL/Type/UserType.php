<?php

namespace App\GQL\Type;

use GraphQL\Type\Definition\ObjectType;
use GraphQL\Type\Definition\ResolveInfo;
use GraphQL\Type\Definition\Type;

final class UserType extends ObjectType
{
    public function __construct()
    {
        parent::__construct([
            'name' => 'User',
            'fields' => [
                'name' => [
                    'type' => Type::string(),
                    'resolve' => static fn ($user, array $args, $context, ResolveInfo $info) => $user->name,
                ],
            ],
        ]);
    }
}
