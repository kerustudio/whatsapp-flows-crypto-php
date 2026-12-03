<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPrivateKey;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\InvalidPublicKey;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\KeyGenerationFailed;
use KeruStudio\WhatsAppFlowsCrypto\FlowCipher;
use KeruStudio\WhatsAppFlowsCrypto\KeyPair;
use KeruStudio\WhatsAppFlowsCrypto\PrivateKey;
use KeruStudio\WhatsAppFlowsCrypto\Testing\FlowClient;
use phpseclib3\Crypt\PublicKeyLoader;

it('generates an unencrypted PKCS#8 key pair that OpenSSL can read', function (): void {
    $keyPair = testKeyPair();

    expect($keyPair->privateKeyPem)->toStartWith('-----BEGIN PRIVATE KEY-----')
        ->and($keyPair->publicKeyPem)->toStartWith('-----BEGIN PUBLIC KEY-----')
        ->and(openssl_pkey_get_details(openssl_pkey_get_private($keyPair->privateKeyPem))['bits'])->toBe(2048);
});

it('generates a passphrase protected key that OpenSSL can read', function (): void {
    $keyPair = KeyPair::generate('correct horse');

    expect($keyPair->privateKeyPem)->toStartWith('-----BEGIN ENCRYPTED PRIVATE KEY-----')
        ->and(openssl_pkey_get_private($keyPair->privateKeyPem, 'correct horse'))->not->toBeFalse();

    $request = FlowClient::for($keyPair)->ping();

    expect((new FlowCipher($keyPair->privateKey('correct horse')))->decrypt($request->body)->isHealthCheck())->toBeTrue();
});

it('loads legacy PKCS#1 keys, plain and passphrase protected', function (): void {
    $rsa = PublicKeyLoader::loadPrivateKey(testKeyPair()->privateKeyPem);
    $plain = $rsa->toString('PKCS1');
    $protected = $rsa->withPassword('legacy')->toString('PKCS1');

    expect($plain)->toStartWith('-----BEGIN RSA PRIVATE KEY-----')
        ->and($protected)->toContain('ENCRYPTED')
        ->and(PrivateKey::fromPem($plain)->publicKey())->toBe(testKeyPair()->publicKeyPem)
        ->and(PrivateKey::fromPem($protected, 'legacy')->publicKey())->toBe(testKeyPair()->publicKeyPem);
});

it('writes PEM with LF line endings and a trailing newline like OpenSSL', function (): void {
    expect(testKeyPair()->privateKeyPem)->not->toContain("\r")->toEndWith("-----\n")
        ->and(testKeyPair()->publicKeyPem)->not->toContain("\r")->toEndWith("-----\n");
});

it('derives the public key from the private key', function (): void {
    expect(testKeyPair()->privateKey()->publicKey())->toBe(testKeyPair()->publicKeyPem);
});

it('refuses keys smaller than 2048 bits', function (): void {
    KeyPair::generate(bits: 1024);
})->throws(KeyGenerationFailed::class);

it('rejects a wrong passphrase', function (): void {
    PrivateKey::fromPem(metaFixture()['private_key'], 'wrong');
})->throws(InvalidPrivateKey::class);

it('rejects garbage', function (): void {
    PrivateKey::fromPem('not a key');
})->throws(InvalidPrivateKey::class);

it('rejects a non RSA key', function (): void {
    $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    openssl_pkey_export($ec, $pem);

    PrivateKey::fromPem($pem);
})->throws(InvalidPrivateKey::class, 'RSA');

it('loads a key from a file', function (): void {
    $path = tempnam(sys_get_temp_dir(), 'key');
    file_put_contents($path, testKeyPair()->privateKeyPem);

    try {
        expect(PrivateKey::fromFile($path)->publicKey())->toBe(testKeyPair()->publicKeyPem);
    } finally {
        unlink($path);
    }
});

it('rejects a missing key file', function (): void {
    PrivateKey::fromFile('/nonexistent/key.pem');
})->throws(InvalidPrivateKey::class);

it('rejects an unreadable public key in the test client', function (): void {
    new FlowClient('nope');
})->throws(InvalidPublicKey::class);

it('keeps private key material out of debug output', function (): void {
    expect(print_r(testKeyPair(), true))->not->toContain('PRIVATE KEY')
        ->and(print_r(testKeyPair()->privateKey(), true))->toContain('2048');
});
