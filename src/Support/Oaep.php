<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Support;

use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PrivateKey;
use phpseclib3\Crypt\RSA\PublicKey;

/**
 * Configures RSA keys for the RSA-OAEP with SHA-256 and MGF1-SHA-256 scheme WhatsApp uses.
 *
 * @internal
 */
final class Oaep
{
    public static function privateKey(PrivateKey $key): ?PrivateKey
    {
        $configured = self::configure($key);

        return $configured instanceof PrivateKey ? $configured : null;
    }

    public static function publicKey(PublicKey $key): ?PublicKey
    {
        $configured = self::configure($key);

        return $configured instanceof PublicKey ? $configured : null;
    }

    private static function configure(RSA $key): ?RSA
    {
        $key = $key->withPadding(RSA::ENCRYPTION_OAEP);
        $key = $key instanceof RSA ? $key->withHash('sha256') : null;
        $key = $key instanceof RSA ? $key->withMGFHash('sha256') : null;

        return $key instanceof RSA ? $key : null;
    }
}
