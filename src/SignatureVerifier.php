<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto;

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidSignature;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\MissingAppSecret;
use SensitiveParameter;

/**
 * Verifies the X-Hub-Signature-256 header WhatsApp sends with every data endpoint request.
 */
final readonly class SignatureVerifier
{
    public const HEADER = 'X-Hub-Signature-256';

    private const PREFIX = 'sha256=';

    /**
     * @var non-empty-list<string>
     */
    private array $secrets;

    /**
     * Pass the previous app secret as well while a rotation is in progress.
     */
    public function __construct(#[SensitiveParameter] string $appSecret, #[SensitiveParameter] string ...$previousAppSecrets)
    {
        $secrets = array_values(array_filter(
            [$appSecret, ...$previousAppSecrets],
            static fn (string $secret): bool => $secret !== '',
        ));

        if ($secrets === []) {
            throw MissingAppSecret::make();
        }

        $this->secrets = $secrets;
    }

    /**
     * @param  string  $payload  The raw, unmodified request body.
     */
    public function verify(string $payload, ?string $signatureHeader): void
    {
        $signatureHeader = trim((string) $signatureHeader);

        if (! str_starts_with($signatureHeader, self::PREFIX)) {
            throw InvalidSignature::missing();
        }

        $signature = strtolower(substr($signatureHeader, strlen(self::PREFIX)));

        foreach ($this->secrets as $secret) {
            if (hash_equals(hash_hmac('sha256', $payload, $secret), $signature)) {
                return;
            }
        }

        throw InvalidSignature::mismatch();
    }

    public function isValid(string $payload, ?string $signatureHeader): bool
    {
        try {
            $this->verify($payload, $signatureHeader);
        } catch (InvalidSignature) {
            return false;
        }

        return true;
    }

    /**
     * Produces the header value WhatsApp would send for the payload, signed with the current app secret.
     */
    public function sign(string $payload): string
    {
        return self::PREFIX.hash_hmac('sha256', $payload, $this->secrets[0]);
    }

    /**
     * @return array{secrets: int}
     */
    public function __debugInfo(): array
    {
        return ['secrets' => count($this->secrets)];
    }
}
