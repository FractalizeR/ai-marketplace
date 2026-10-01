<?php

namespace App\GraphQL\Resolver;

use GraphQL\Type\Definition\ResolveInfo;

final class AccountResolver
{
    public function __invoke(mixed $root, array $args, mixed $context, ResolveInfo $info): array
    {
        return ['id' => $args['id'] ?? null];
    }
}
