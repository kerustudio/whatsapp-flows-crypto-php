<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

final class InvalidPayload extends EndpointException
{
    public static function missingField(string $field): self
    {
        return new self(sprintf('The encrypted request is missing the [%s] field.', $field));
    }

    public static function invalidEncoding(string $field): self
    {
        return new self(sprintf('The [%s] field is not valid base64.', $field));
    }

    public static function malformedJson(): self
    {
        return new self('The request payload is not a valid JSON object.');
    }

    public static function unsupportedAction(string $action): self
    {
        return new self(sprintf('The action [%s] is not supported.', $action));
    }

    public function statusCode(): int
    {
        return 400;
    }
}
