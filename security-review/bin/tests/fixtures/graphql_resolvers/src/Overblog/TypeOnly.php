<?php

namespace Acme\Overblog;

use Overblog\GraphQLBundle\Annotation as GQL;

#[GQL\Type(name: "RootQuery")]
final class TypeOnly
{
    #[GQL\Field(type: "String")]
    public string $label = 'synthetic';
}
