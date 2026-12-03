<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use RuntimeException;

/**
 * An error that WhatsApp expects the data endpoint to answer with a specific HTTP status code.
 */
abstract class EndpointException extends RuntimeException implements FlowCryptoException
{
    abstract public function statusCode(): int;
}
