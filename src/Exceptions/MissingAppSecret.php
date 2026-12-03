<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use InvalidArgumentException;

final class MissingAppSecret extends InvalidArgumentException implements FlowCryptoException
{
    public static function make(): self
    {
        return new self('An app secret is required to verify WhatsApp Flows request signatures.');
    }
}
