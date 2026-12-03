<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Support;

/**
 * @internal
 */
final class Pem
{
    /**
     * Normalizes PEM output to LF line endings with a trailing newline, as OpenSSL writes it.
     */
    public static function normalize(string $pem): string
    {
        return rtrim(str_replace("\r\n", "\n", $pem))."\n";
    }
}
