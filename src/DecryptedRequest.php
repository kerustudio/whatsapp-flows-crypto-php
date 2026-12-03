<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto;

use JsonException;
use KeruStudio\WhatsAppFlowsCrypto\Enums\Action;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\EncryptionFailed;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPayload;
use KeruStudio\WhatsAppFlowsCrypto\Support\AesGcm;
use SensitiveParameter;

final readonly class DecryptedRequest
{
    /**
     * @param  array<array-key, mixed>  $data
     * @param  array<array-key, mixed>  $payload
     */
    private function __construct(
        public Action $action,
        public string $version,
        public ?string $screen,
        public array $data,
        public ?string $flowToken,
        public array $payload,
        #[SensitiveParameter]
        private string $aesKey,
        private string $initialVector,
    ) {}

    /**
     * @internal
     *
     * @param  array<array-key, mixed>  $payload
     */
    public static function fromPayload(array $payload, #[SensitiveParameter] string $aesKey, string $initialVector): self
    {
        $rawAction = $payload['action'] ?? null;
        $action = is_string($rawAction) ? Action::tryFrom($rawAction) : null;

        if ($action === null) {
            throw InvalidPayload::unsupportedAction(is_scalar($rawAction) ? (string) $rawAction : get_debug_type($rawAction));
        }

        $version = $payload['version'] ?? null;
        $screen = $payload['screen'] ?? null;
        $data = $payload['data'] ?? null;
        $flowToken = $payload['flow_token'] ?? null;

        return new self(
            action: $action,
            version: is_scalar($version) ? (string) $version : '',
            screen: is_string($screen) && $screen !== '' ? $screen : null,
            data: is_array($data) ? $data : [],
            flowToken: is_string($flowToken) && $flowToken !== '' ? $flowToken : null,
            payload: $payload,
            aesKey: $aesKey,
            initialVector: $initialVector,
        );
    }

    public function isHealthCheck(): bool
    {
        return $this->action === Action::Ping;
    }

    /**
     * WhatsApp reports that the previous response was invalid; answer with acknowledgedResponse().
     */
    public function isErrorNotification(): bool
    {
        return array_key_exists('error', $this->data);
    }

    /**
     * Encrypts a response for this request and returns the base64 body WhatsApp expects.
     *
     * @param  array<array-key, mixed>  $response
     */
    public function encrypt(array $response): string
    {
        try {
            $json = json_encode($response, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $exception) {
            throw EncryptionFailed::unencodable($exception);
        }

        return base64_encode(AesGcm::encrypt($json, $this->aesKey, AesGcm::flip($this->initialVector)));
    }

    public function healthCheckResponse(): string
    {
        return $this->encrypt(['data' => ['status' => 'active']]);
    }

    public function acknowledgedResponse(): string
    {
        return $this->encrypt(['data' => ['acknowledged' => true]]);
    }

    /**
     * @return array{action: Action, version: string, screen: ?string, data: array<array-key, mixed>, flowToken: ?string}
     */
    public function __debugInfo(): array
    {
        return [
            'action' => $this->action,
            'version' => $this->version,
            'screen' => $this->screen,
            'data' => $this->data,
            'flowToken' => $this->flowToken,
        ];
    }
}
