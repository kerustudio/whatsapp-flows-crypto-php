<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\EncryptedPayload;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPayload;

$valid = [
    'encrypted_flow_data' => base64_encode('data'),
    'encrypted_aes_key' => base64_encode('key'),
    'initial_vector' => base64_encode('iv'),
];

it('decodes the three base64 fields', function () use ($valid): void {
    $payload = EncryptedPayload::fromArray($valid);

    expect($payload->encryptedFlowData)->toBe('data')
        ->and($payload->encryptedAesKey)->toBe('key')
        ->and($payload->initialVector)->toBe('iv')
        ->and($payload->toArray())->toBe($valid);
});

it('rejects a missing field', function (string $field) use ($valid): void {
    unset($valid[$field]);

    EncryptedPayload::fromArray($valid);
})->with(['encrypted_flow_data', 'encrypted_aes_key', 'initial_vector'])->throws(InvalidPayload::class, 'missing');

it('rejects a field that is not base64', function () use ($valid): void {
    EncryptedPayload::fromArray([...$valid, 'initial_vector' => '%%%']);
})->throws(InvalidPayload::class, 'base64');

it('rejects a non-string field', function () use ($valid): void {
    EncryptedPayload::fromArray([...$valid, 'encrypted_aes_key' => ['nested']]);
})->throws(InvalidPayload::class);

it('rejects malformed JSON', function (string $json): void {
    EncryptedPayload::fromJson($json);
})->with(['{', '"string"', '42'])->throws(InvalidPayload::class);

it('maps invalid payloads to HTTP 400', function (): void {
    expect(InvalidPayload::malformedJson()->statusCode())->toBe(400);
});
