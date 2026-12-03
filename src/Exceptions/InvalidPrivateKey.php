<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use InvalidArgumentException;

final class InvalidPrivateKey extends InvalidArgumentException implements FlowCryptoException
{
    public static function unreadable(): self
    {
        return new self('The private key could not be loaded. Check the PEM contents and passphrase.');
    }

    public static function notRsa(): self
    {
        return new self('The private key must be an RSA key.');
    }
}
