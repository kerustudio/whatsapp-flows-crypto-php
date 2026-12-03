<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto;

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\DecryptionFailed;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPrivateKey;
use KeruStudio\WhatsAppFlowsCrypto\Support\Oaep;
use KeruStudio\WhatsAppFlowsCrypto\Support\Pem;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA\PrivateKey as RsaPrivateKey;
use phpseclib3\Crypt\RSA\PublicKey as RsaPublicKey;
use SensitiveParameter;
use Throwable;

final readonly class PrivateKey
{
    private function __construct(private RsaPrivateKey $key) {}

    public static function fromPem(#[SensitiveParameter] string $pem, #[SensitiveParameter] ?string $passphrase = null): self
    {
        try {
            $key = $passphrase === null
                ? PublicKeyLoader::loadPrivateKey($pem)
                : PublicKeyLoader::loadPrivateKey($pem, $passphrase);
        } catch (Throwable) {
            throw InvalidPrivateKey::unreadable();
        }

        $key = $key instanceof RsaPrivateKey ? Oaep::privateKey($key) : null;

        if (! $key instanceof RsaPrivateKey) {
            throw InvalidPrivateKey::notRsa();
        }

        return new self($key);
    }

    public static function fromFile(string $path, #[SensitiveParameter] ?string $passphrase = null): self
    {
        $pem = is_readable($path) ? file_get_contents($path) : false;

        if ($pem === false) {
            throw InvalidPrivateKey::unreadable();
        }

        return self::fromPem($pem, $passphrase);
    }

    /**
     * The matching public key, PEM encoded, ready to upload to WhatsApp.
     */
    public function publicKey(): string
    {
        $publicKey = $this->key->getPublicKey();

        if (! $publicKey instanceof RsaPublicKey) {
            throw InvalidPrivateKey::notRsa();
        }

        $pem = $publicKey->toString('PKCS8');

        if (! is_string($pem)) {
            throw InvalidPrivateKey::notRsa();
        }

        return Pem::normalize($pem);
    }

    /**
     * @internal
     */
    public function decrypt(string $ciphertext): string
    {
        try {
            $plaintext = $this->key->decrypt($ciphertext);
        } catch (Throwable) {
            throw DecryptionFailed::aesKey();
        }

        if (! is_string($plaintext)) {
            throw DecryptionFailed::aesKey();
        }

        return $plaintext;
    }

    /**
     * @return array{type: string, bits: int}
     */
    public function __debugInfo(): array
    {
        return ['type' => 'RSA', 'bits' => $this->key->getLength()];
    }
}
