<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto;

use JsonException;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPayload;

final readonly class EncryptedPayload
{
    public function __construct(
        public string $encryptedAesKey,
        public string $encryptedFlowData,
        public string $initialVector,
    ) {}

    /**
     * @param  array<array-key, mixed>  $body
     */
    public static function fromArray(array $body): self
    {
        return new self(
            self::decodeField($body, 'encrypted_aes_key'),
            self::decodeField($body, 'encrypted_flow_data'),
            self::decodeField($body, 'initial_vector'),
        );
    }

    public static function fromJson(string $json): self
    {
        try {
            $body = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw InvalidPayload::malformedJson();
        }

        if (! is_array($body)) {
            throw InvalidPayload::malformedJson();
        }

        return self::fromArray($body);
    }

    /**
     * @return array{encrypted_flow_data: string, encrypted_aes_key: string, initial_vector: string}
     */
    public function toArray(): array
    {
        return [
            'encrypted_flow_data' => base64_encode($this->encryptedFlowData),
            'encrypted_aes_key' => base64_encode($this->encryptedAesKey),
            'initial_vector' => base64_encode($this->initialVector),
        ];
    }

    /**
     * @param  array<array-key, mixed>  $body
     */
    private static function decodeField(array $body, string $field): string
    {
        $value = $body[$field] ?? null;

        if (! is_string($value) || $value === '') {
            throw InvalidPayload::missingField($field);
        }

        $decoded = base64_decode($value, true);

        if ($decoded === false || $decoded === '') {
            throw InvalidPayload::invalidEncoding($field);
        }

        return $decoded;
    }
}
