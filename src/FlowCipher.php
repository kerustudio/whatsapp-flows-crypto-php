<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto;

use JsonException;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\DecryptionFailed;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPayload;
use KeruStudio\WhatsAppFlowsCrypto\Support\AesGcm;
use SensitiveParameter;

final readonly class FlowCipher
{
    public function __construct(private PrivateKey $privateKey) {}

    public static function fromPem(#[SensitiveParameter] string $pem, #[SensitiveParameter] ?string $passphrase = null): self
    {
        return new self(PrivateKey::fromPem($pem, $passphrase));
    }

    /**
     * @param  EncryptedPayload|array<array-key, mixed>|string  $payload  The request body as a payload, decoded array or raw JSON.
     */
    public function decrypt(EncryptedPayload|array|string $payload): DecryptedRequest
    {
        $payload = match (true) {
            is_array($payload) => EncryptedPayload::fromArray($payload),
            is_string($payload) => EncryptedPayload::fromJson($payload),
            default => $payload,
        };

        $aesKey = $this->privateKey->decrypt($payload->encryptedAesKey);

        if (strlen($aesKey) !== AesGcm::KEY_LENGTH) {
            throw DecryptionFailed::aesKey();
        }

        $json = AesGcm::decrypt($payload->encryptedFlowData, $aesKey, $payload->initialVector)
            ?? throw DecryptionFailed::flowData();

        try {
            $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw InvalidPayload::malformedJson();
        }

        if (! is_array($decoded)) {
            throw InvalidPayload::malformedJson();
        }

        return DecryptedRequest::fromPayload($decoded, $aesKey, $payload->initialVector);
    }
}
