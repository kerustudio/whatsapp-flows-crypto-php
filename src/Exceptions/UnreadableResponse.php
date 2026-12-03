<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use RuntimeException;

final class UnreadableResponse extends RuntimeException implements FlowCryptoException
{
    public static function make(string $reason): self
    {
        return new self('The endpoint response could not be read: '.$reason);
    }
}
