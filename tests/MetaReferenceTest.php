<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\FlowTokenExpired;
use KeruStudio\WhatsAppFlowsCrypto\FlowCipher;
use KeruStudio\WhatsAppFlowsCrypto\PrivateKey;
use KeruStudio\WhatsAppFlowsCrypto\SignatureVerifier;

it('loads a key made by the reference key generator', function (): void {
    $fixture = metaFixture();

    expect($fixture['private_key'])->toContain('DEK-Info: DES-EDE3-CBC')
        ->and(PrivateKey::fromPem($fixture['private_key'], $fixture['passphrase'])->publicKey())
        ->toBe($fixture['public_key']);
});

it('decrypts a request encrypted by the reference implementation', function (): void {
    $fixture = metaFixture();

    $request = FlowCipher::fromPem($fixture['private_key'], $fixture['passphrase'])->decrypt($fixture['raw_body']);

    expect($request->payload)->toBe($fixture['expected_payload'])
        ->and($request->screen)->toBe('WELCOME')
        ->and($request->flowToken)->toBe('fixture-token');
});

it('encrypts a response byte for byte like the reference implementation', function (): void {
    $fixture = metaFixture();

    $request = FlowCipher::fromPem($fixture['private_key'], $fixture['passphrase'])->decrypt($fixture['raw_body']);

    expect($request->encrypt($fixture['response']))->toBe($fixture['expected_encrypted_response']);
});

it('verifies a signature produced by the reference HMAC', function (): void {
    $fixture = metaFixture();

    expect((new SignatureVerifier($fixture['app_secret']))->isValid($fixture['raw_body'], $fixture['signature']))->toBeTrue();
});

it('encrypts an expired flow token body like the reference implementation', function (): void {
    $fixture = metaFixture();

    $request = FlowCipher::fromPem($fixture['private_key'], $fixture['passphrase'])->decrypt($fixture['raw_body']);

    expect((new FlowTokenExpired($request, $fixture['expired_message']))->responseBody())
        ->toBe($fixture['expected_encrypted_expired_response']);
});
