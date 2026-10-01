<?php

namespace Acme\Webonyx;

use GraphQL\Type\Definition\ResolveInfo;

final class ResolveInfoMentionOnly
{
    /** Maps a synthetic field name to the class that describes it. */
    public const DESCRIBED_BY = ResolveInfo::class;
}
