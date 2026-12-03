<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Testing;

use JsonException;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\UnreadableResponse;
use KeruStudio\WhatsAppFlowsCrypto\SignatureVerifier;
use KeruStudio\WhatsAppFlowsCrypto\Support\AesGcm;
use SensitiveParameter;

final readonly class SimulatedRequest
{
    /**
     * @internal
     */
    public function __construct(
        public string $body,
        public ?string $signature,
        #[SensitiveParameter]
        private string $aesKey,
        private string $initialVector,
    ) {}

    /**
     * @return array<string, string>
     */
    public function headers(): array
    {
        $headers = ['Content-Type' => 'application/json'];

        if ($this->signature !== null) {
            $headers[SignatureVerifier::HEADER] = $this->signature;
        }

        return $headers;
    }

    /**
     * @return array<array-key, mixed>
     */
    public function toArray(): array
    {
        $decoded = json_decode($this->body, true, 512, JSON_THROW_ON_ERROR);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * Decrypts the base64 body the endpoint returned, as the WhatsApp client would.
     *
     * @return array<array-key, mixed>
     */
    public function decryptResponse(string $responseBody): array
    {
        $ciphertext = base64_decode(trim($responseBody), true);

        if ($ciphertext === false || $ciphertext === '') {
            throw UnreadableResponse::make('the body is not base64 encoded.');
        }

        $json = AesGcm::decrypt($ciphertext, $this->aesKey, AesGcm::flip($this->initialVector))
            ?? throw UnreadableResponse::make('decryption or authentication failed.');

        try {
            $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw UnreadableResponse::make('the decrypted body is not valid JSON.');
        }

        if (! is_array($decoded)) {
            throw UnreadableResponse::make('the decrypted body is not a JSON object.');
        }

        return $decoded;
    }

    /**
     * @return array{body: string, signature: ?string}
     */
    public function __debugInfo(): array
    {
        return ['body' => $this->body, 'signature' => $this->signature];
    }
}
