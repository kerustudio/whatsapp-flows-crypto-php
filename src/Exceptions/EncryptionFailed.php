<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use RuntimeException;
use Throwable;

final class EncryptionFailed extends RuntimeException implements FlowCryptoException
{
    public static function unencodable(Throwable $previous): self
    {
        return new self('The response could not be encoded as JSON: '.$previous->getMessage(), 0, $previous);
    }

    public static function cipherFailure(): self
    {
        return new self('OpenSSL failed to encrypt the payload.');
    }
}
