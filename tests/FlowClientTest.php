<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\UnreadableResponse;
use KeruStudio\WhatsAppFlowsCrypto\SignatureVerifier;
use KeruStudio\WhatsAppFlowsCrypto\Testing\FlowClient;

it('signs requests when given an app secret', function (): void {
    $request = FlowClient::for(testKeyPair(), 'secret')->ping();

    expect($request->headers())->toHaveKey('X-Hub-Signature-256')
        ->and((new SignatureVerifier('secret'))->isValid($request->body, $request->signature))->toBeTrue();
});

it('sends unsigned requests without an app secret', function (): void {
    expect(FlowClient::for(testKeyPair())->ping()->headers())->toBe(['Content-Type' => 'application/json']);
});

it('rejects a response that is not base64', function (): void {
    FlowClient::for(testKeyPair())->ping()->decryptResponse('{"data":{}}');
})->throws(UnreadableResponse::class, 'base64');

it('rejects a response encrypted for another request', function (): void {
    FlowClient::for(testKeyPair())->ping()->decryptResponse(base64_encode(random_bytes(64)));
})->throws(UnreadableResponse::class, 'authentication');
