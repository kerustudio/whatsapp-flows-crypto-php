<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\EncryptedPayload;
use KeruStudio\WhatsAppFlowsCrypto\Enums\Action;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\DecryptionFailed;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPayload;
use KeruStudio\WhatsAppFlowsCrypto\FlowCipher;
use KeruStudio\WhatsAppFlowsCrypto\Testing\FlowClient;

it('round trips a request and response', function (): void {
    $request = FlowClient::for(testKeyPair())->dataExchange('WELCOME', ['branch' => '3'], 'token-1');

    $decrypted = (new FlowCipher(testKeyPair()->privateKey()))->decrypt($request->body);

    expect($decrypted->action)->toBe(Action::DataExchange)
        ->and($decrypted->version)->toBe('3.0')
        ->and($decrypted->screen)->toBe('WELCOME')
        ->and($decrypted->data)->toBe(['branch' => '3'])
        ->and($decrypted->flowToken)->toBe('token-1')
        ->and($request->decryptResponse($decrypted->encrypt(['screen' => 'SERVICE', 'data' => ['ok' => true]])))
        ->toBe(['screen' => 'SERVICE', 'data' => ['ok' => true]]);
});

it('accepts the body as raw JSON, a decoded array or a payload object', function (string $format): void {
    $request = FlowClient::for(testKeyPair())->ping();

    $input = match ($format) {
        'json' => $request->body,
        'array' => $request->toArray(),
        'payload' => EncryptedPayload::fromJson($request->body),
    };

    expect((new FlowCipher(testKeyPair()->privateKey()))->decrypt($input)->isHealthCheck())->toBeTrue();
})->with(['json', 'array', 'payload']);

it('answers 421 when the request was encrypted for another key', function (): void {
    $request = FlowClient::for(otherKeyPair())->ping();

    (new FlowCipher(testKeyPair()->privateKey()))->decrypt($request->body);
})->throws(DecryptionFailed::class, 'AES key');

it('answers 421 when the flow data was tampered with', function (): void {
    $body = FlowClient::for(testKeyPair())->ping()->toArray();
    $data = base64_decode($body['encrypted_flow_data'], true);
    $data[0] = chr(ord($data[0]) ^ 0x01);
    $body['encrypted_flow_data'] = base64_encode($data);

    (new FlowCipher(testKeyPair()->privateKey()))->decrypt($body);
})->throws(DecryptionFailed::class, 'flow data');

it('answers 421 when the initial vector was swapped', function (): void {
    $body = FlowClient::for(testKeyPair())->ping()->toArray();
    $body['initial_vector'] = base64_encode(random_bytes(16));

    (new FlowCipher(testKeyPair()->privateKey()))->decrypt($body);
})->throws(DecryptionFailed::class);

it('maps decryption failures to HTTP 421', function (): void {
    expect(DecryptionFailed::aesKey()->statusCode())->toBe(421);
});

it('rejects an unsupported action', function (): void {
    $request = FlowClient::for(testKeyPair())->send(['version' => '3.0', 'action' => 'teleport']);

    (new FlowCipher(testKeyPair()->privateKey()))->decrypt($request->body);
})->throws(InvalidPayload::class, 'teleport');

it('rejects a decrypted payload that is not a JSON object', function (): void {
    $request = FlowClient::for(testKeyPair())->send([]);

    (new FlowCipher(testKeyPair()->privateKey()))->decrypt($request->body);
})->throws(InvalidPayload::class);
