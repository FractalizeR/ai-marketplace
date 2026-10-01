<?php

namespace Acme\Webonyx;

use GraphQL\Type\Definition\ResolveInfo;
use GraphQL\Type\Definition\Type;

final class FieldMapType
{
    public static function fields(): array
    {
        return [
            'widget' => [
                'type' => Type::string(),
                "resolve" => static fn ($root, array $args) => $root['widget'] ?? null,
            ],
        ];
    }
}
