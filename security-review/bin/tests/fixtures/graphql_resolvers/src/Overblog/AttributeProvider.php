<?php

namespace Acme\Overblog;

use Overblog\GraphQLBundle\Annotation as GQL;

#[GQL\Provider]
final class AttributeProvider
{
    #[GQL\Query(type: "String")]
    public function ping(): string
    {
        return 'pong';
    }
}
