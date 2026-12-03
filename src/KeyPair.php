<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto;

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\KeyGenerationFailed;
use KeruStudio\WhatsAppFlowsCrypto\Support\Pem;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PrivateKey as RsaPrivateKey;
use SensitiveParameter;

final readonly class KeyPair
{
    public const MINIMUM_BITS = 2048;

    private function __construct(
        #[SensitiveParameter]
        public string $privateKeyPem,
        public string $publicKeyPem,
    ) {}

    /**
     * Generates an RSA key pair. The private key is PKCS#8, encrypted when a passphrase is given.
     */
    public static function generate(#[SensitiveParameter] ?string $passphrase = null, int $bits = self::MINIMUM_BITS): self
    {
        if ($bits < self::MINIMUM_BITS) {
            throw KeyGenerationFailed::keyTooSmall($bits, self::MINIMUM_BITS);
        }

        $passphrase = $passphrase === '' ? null : $passphrase;
        $key = RSA::createKey($bits);
        $exportable = $passphrase === null ? $key : $key->withPassword($passphrase);
        $privateKeyPem = $exportable instanceof RsaPrivateKey ? $exportable->toString('PKCS8') : null;

        if (! is_string($privateKeyPem)) {
            throw KeyGenerationFailed::exportFailed();
        }

        $privateKeyPem = Pem::normalize($privateKeyPem);

        return new self($privateKeyPem, PrivateKey::fromPem($privateKeyPem, $passphrase)->publicKey());
    }

    public function privateKey(#[SensitiveParameter] ?string $passphrase = null): PrivateKey
    {
        return PrivateKey::fromPem($this->privateKeyPem, $passphrase);
    }

    /**
     * @return array{publicKeyPem: string}
     */
    public function __debugInfo(): array
    {
        return ['publicKeyPem' => $this->publicKeyPem];
    }
}
