<?php

namespace Acme\Gql;

use GraphQL\Type\Definition\ResolveInfo;

final class RootQuery
{
    public function resolveField($root, $args, $context, ResolveInfo $info)
    {
        return null;
    }
}
