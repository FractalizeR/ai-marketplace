<?php

namespace Acme\Overblog;

use Overblog\GraphQLBundle\Definition\Resolver\QueryInterface;

final class UserResolver implements QueryInterface
{
    public function __invoke(int $id): array
    {
        return ['id' => $id];
    }
}
