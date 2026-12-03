<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

/**
 * WhatsApp answers HTTP 421 by downloading the business public key again and retrying the request.
 */
final class DecryptionFailed extends EndpointException
{
    public static function aesKey(): self
    {
        return new self('The AES key could not be decrypted with the configured private key.');
    }

    public static function flowData(): self
    {
        return new self('The flow data could not be decrypted or failed authentication.');
    }

    public function statusCode(): int
    {
        return 421;
    }
}
