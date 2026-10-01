<?php

namespace Acme\Overblog;

use Overblog\GraphQLBundle\Annotation as GQL;

/**
 * @GQL\Provider
 */
final class DocblockMutation
{
    /**
     * @GQL\Mutation(type="Boolean")
     */
    public function rename(string $name): bool
    {
        return true;
    }
}
