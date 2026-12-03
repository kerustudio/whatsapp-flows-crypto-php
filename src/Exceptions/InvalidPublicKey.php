<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use InvalidArgumentException;

final class InvalidPublicKey extends InvalidArgumentException implements FlowCryptoException
{
    public static function unreadable(): self
    {
        return new self('The public key could not be loaded as an RSA public key.');
    }
}
