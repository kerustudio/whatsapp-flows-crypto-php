<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\DecryptedRequest;
use KeruStudio\WhatsAppFlowsCrypto\Enums\Action;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\EncryptionFailed;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\FlowTokenExpired;
use KeruStudio\WhatsAppFlowsCrypto\FlowCipher;
use KeruStudio\WhatsAppFlowsCrypto\Testing\FlowClient;
use KeruStudio\WhatsAppFlowsCrypto\Testing\SimulatedRequest;

function decrypt(SimulatedRequest $request): DecryptedRequest
{
    return (new FlowCipher(testKeyPair()->privateKey()))->decrypt($request->body);
}

it('answers a health check', function (): void {
    $request = FlowClient::for(testKeyPair())->ping();
    $decrypted = decrypt($request);

    expect($decrypted->isHealthCheck())->toBeTrue()
        ->and($decrypted->screen)->toBeNull()
        ->and($decrypted->data)->toBe([])
        ->and($request->decryptResponse($decrypted->healthCheckResponse()))->toBe(['data' => ['status' => 'active']]);
});

it('acknowledges an error notification', function (): void {
    $request = FlowClient::for(testKeyPair())->errorNotification('SERVICE', 'INVALID_SCREEN', 'Unknown screen', 'token-1');
    $decrypted = decrypt($request);

    expect($decrypted->isErrorNotification())->toBeTrue()
        ->and($request->decryptResponse($decrypted->acknowledgedResponse()))->toBe(['data' => ['acknowledged' => true]]);
});

it('exposes INIT and BACK requests without a screen', function (): void {
    expect(decrypt(FlowClient::for(testKeyPair())->init('token-1'))->action)->toBe(Action::Init)
        ->and(decrypt(FlowClient::for(testKeyPair())->back())->action)->toBe(Action::Back);
});

it('uses a fresh flipped IV per request so responses differ', function (): void {
    $response = ['data' => ['status' => 'active']];

    expect(decrypt(FlowClient::for(testKeyPair())->ping())->encrypt($response))
        ->not->toBe(decrypt(FlowClient::for(testKeyPair())->ping())->encrypt($response));
});

it('refuses to encrypt a response that is not valid JSON', function (): void {
    decrypt(FlowClient::for(testKeyPair())->ping())->encrypt(['bad' => "\xB1\x31"]);
})->throws(EncryptionFailed::class);

it('keeps the AES key out of debug output', function (): void {
    $output = print_r(decrypt(FlowClient::for(testKeyPair())->ping()), true);

    expect($output)->not->toContain('aesKey')->not->toContain('initialVector');
});

it('answers an expired flow token with an encrypted 427 body', function (): void {
    $request = FlowClient::for(testKeyPair())->init('stale-token');
    $exception = new FlowTokenExpired(decrypt($request), 'This booking has expired.');

    expect($exception->statusCode())->toBe(427)
        ->and($request->decryptResponse($exception->responseBody()))->toBe(['error_msg' => 'This booking has expired.']);
});
