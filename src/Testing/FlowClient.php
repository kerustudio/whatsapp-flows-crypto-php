<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Testing;

use KeruStudio\WhatsAppFlowsCrypto\EncryptedPayload;
use KeruStudio\WhatsAppFlowsCrypto\Enums\Action;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\EncryptionFailed;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPublicKey;
use KeruStudio\WhatsAppFlowsCrypto\KeyPair;
use KeruStudio\WhatsAppFlowsCrypto\SignatureVerifier;
use KeruStudio\WhatsAppFlowsCrypto\Support\AesGcm;
use KeruStudio\WhatsAppFlowsCrypto\Support\Oaep;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA\PublicKey as RsaPublicKey;
use SensitiveParameter;
use Throwable;

/**
 * Encrypts and signs requests the way the WhatsApp client does, for testing data endpoints.
 */
final readonly class FlowClient
{
    public const VERSION = '3.0';

    private RsaPublicKey $publicKey;

    private ?SignatureVerifier $signer;

    public function __construct(string $publicKeyPem, #[SensitiveParameter] ?string $appSecret = null)
    {
        try {
            $key = PublicKeyLoader::loadPublicKey($publicKeyPem);
        } catch (Throwable) {
            throw InvalidPublicKey::unreadable();
        }

        $key = $key instanceof RsaPublicKey ? Oaep::publicKey($key) : null;

        if (! $key instanceof RsaPublicKey) {
            throw InvalidPublicKey::unreadable();
        }

        $this->publicKey = $key;
        $this->signer = $appSecret === null || $appSecret === '' ? null : new SignatureVerifier($appSecret);
    }

    public static function for(KeyPair $keyPair, #[SensitiveParameter] ?string $appSecret = null): self
    {
        return new self($keyPair->publicKeyPem, $appSecret);
    }

    /**
     * @param  array<array-key, mixed>  $payload
     */
    public function send(array $payload): SimulatedRequest
    {
        $aesKey = random_bytes(AesGcm::KEY_LENGTH);
        $initialVector = random_bytes(16);

        $encryptedAesKey = $this->publicKey->encrypt($aesKey);

        if (! is_string($encryptedAesKey)) {
            throw EncryptionFailed::cipherFailure();
        }

        $encrypted = new EncryptedPayload(
            encryptedAesKey: $encryptedAesKey,
            encryptedFlowData: AesGcm::encrypt(json_encode($payload, JSON_THROW_ON_ERROR), $aesKey, $initialVector),
            initialVector: $initialVector,
        );

        $body = json_encode($encrypted->toArray(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        return new SimulatedRequest($body, $this->signer?->sign($body), $aesKey, $initialVector);
    }

    public function ping(): SimulatedRequest
    {
        return $this->send(['version' => self::VERSION, 'action' => Action::Ping->value]);
    }

    /**
     * @param  array<array-key, mixed>  $data
     */
    public function init(?string $flowToken = null, array $data = []): SimulatedRequest
    {
        return $this->send($this->payload(Action::Init, null, $data, $flowToken));
    }

    /**
     * @param  array<array-key, mixed>  $data
     */
    public function back(?string $screen = null, ?string $flowToken = null, array $data = []): SimulatedRequest
    {
        return $this->send($this->payload(Action::Back, $screen, $data, $flowToken));
    }

    /**
     * @param  array<array-key, mixed>  $data
     */
    public function dataExchange(string $screen, array $data = [], ?string $flowToken = null): SimulatedRequest
    {
        return $this->send($this->payload(Action::DataExchange, $screen, $data, $flowToken));
    }

    public function errorNotification(string $screen, string $error, string $message, ?string $flowToken = null): SimulatedRequest
    {
        return $this->send($this->payload(Action::DataExchange, $screen, ['error' => $error, 'error_message' => $message], $flowToken));
    }

    /**
     * @param  array<array-key, mixed>  $data
     * @return array<string, mixed>
     */
    private function payload(Action $action, ?string $screen, array $data, ?string $flowToken): array
    {
        return array_filter([
            'version' => self::VERSION,
            'action' => $action->value,
            'screen' => $screen,
            'data' => $data,
            'flow_token' => $flowToken,
        ], static fn (mixed $value): bool => $value !== null);
    }
}
