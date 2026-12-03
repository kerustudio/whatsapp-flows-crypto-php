<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use InvalidArgumentException;

final class KeyGenerationFailed extends InvalidArgumentException implements FlowCryptoException
{
    public static function keyTooSmall(int $bits, int $minimum): self
    {
        return new self(sprintf('RSA keys must be at least %d bits, %d given.', $minimum, $bits));
    }

    public static function exportFailed(): self
    {
        return new self('The generated private key could not be exported.');
    }
}
