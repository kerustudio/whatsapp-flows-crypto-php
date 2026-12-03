<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidSignature;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\MissingAppSecret;
use KeruStudio\WhatsAppFlowsCrypto\SignatureVerifier;

it('accepts a valid signature', function (): void {
    $verifier = new SignatureVerifier('secret');

    $verifier->verify('{"a":1}', 'sha256='.hash_hmac('sha256', '{"a":1}', 'secret'));
})->throwsNoExceptions();

it('accepts an uppercase hex digest', function (): void {
    expect((new SignatureVerifier('secret'))->isValid('body', 'sha256='.strtoupper(hash_hmac('sha256', 'body', 'secret'))))->toBeTrue();
});

it('rejects a missing or malformed header', function (?string $header): void {
    (new SignatureVerifier('secret'))->verify('body', $header);
})->with([null, '', 'sha1=abc', hash_hmac('sha256', 'body', 'secret')])->throws(InvalidSignature::class, 'no valid');

it('rejects a signature made with another secret', function (): void {
    (new SignatureVerifier('secret'))->verify('body', 'sha256='.hash_hmac('sha256', 'body', 'other'));
})->throws(InvalidSignature::class, 'does not match');

it('rejects a signature over a modified body', function (): void {
    $verifier = new SignatureVerifier('secret');

    $verifier->verify('{"a": 1}', $verifier->sign('{"a":1}'));
})->throws(InvalidSignature::class);

it('accepts the previous secret during a rotation', function (): void {
    $old = new SignatureVerifier('old-secret');

    expect((new SignatureVerifier('new-secret', 'old-secret'))->isValid('body', $old->sign('body')))->toBeTrue()
        ->and((new SignatureVerifier('new-secret'))->isValid('body', $old->sign('body')))->toBeFalse();
});

it('requires an app secret', function (): void {
    new SignatureVerifier('', '');
})->throws(MissingAppSecret::class);

it('maps signature failures to HTTP 432', function (): void {
    expect(InvalidSignature::mismatch()->statusCode())->toBe(432);
});

it('keeps secrets out of debug output', function (): void {
    expect(print_r(new SignatureVerifier('top-secret'), true))->not->toContain('top-secret');
});
