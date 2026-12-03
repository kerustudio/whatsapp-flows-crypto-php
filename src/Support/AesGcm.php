<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Support;

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\EncryptionFailed;
use SensitiveParameter;

/**
 * @internal
 */
final class AesGcm
{
    public const KEY_LENGTH = 16;

    public const TAG_LENGTH = 16;

    private const CIPHER = 'aes-128-gcm';

    /**
     * Encrypts the plaintext and returns the ciphertext with the authentication tag appended.
     */
    public static function encrypt(string $plaintext, #[SensitiveParameter] string $key, string $iv): string
    {
        $tag = '';

        $ciphertext = openssl_encrypt($plaintext, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, '', self::TAG_LENGTH);

        if ($ciphertext === false) {
            throw EncryptionFailed::cipherFailure();
        }

        return $ciphertext.$tag;
    }

    /**
     * Decrypts ciphertext that carries its authentication tag in the trailing bytes.
     */
    public static function decrypt(string $ciphertextWithTag, #[SensitiveParameter] string $key, string $iv): ?string
    {
        if (strlen($ciphertextWithTag) <= self::TAG_LENGTH || strlen($key) !== self::KEY_LENGTH || $iv === '') {
            return null;
        }

        $plaintext = openssl_decrypt(
            substr($ciphertextWithTag, 0, -self::TAG_LENGTH),
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            substr($ciphertextWithTag, -self::TAG_LENGTH),
        );

        return $plaintext === false ? null : $plaintext;
    }

    /**
     * WhatsApp derives the response IV by inverting every bit of the request IV.
     */
    public static function flip(string $iv): string
    {
        return ~$iv;
    }
}
