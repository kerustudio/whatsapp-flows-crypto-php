<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

final class InvalidSignature extends EndpointException
{
    public static function missing(): self
    {
        return new self('The request has no valid X-Hub-Signature-256 header.');
    }

    public static function mismatch(): self
    {
        return new self('The request signature does not match any configured app secret.');
    }

    public function statusCode(): int
    {
        return 432;
    }
}
