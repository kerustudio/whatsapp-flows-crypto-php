# WhatsApp Flows Crypto

[![Tests](https://github.com/kerustudio/whatsapp-flows-crypto-php/actions/workflows/tests.yml/badge.svg)](https://github.com/kerustudio/whatsapp-flows-crypto-php/actions/workflows/tests.yml)
[![Latest Version](https://img.shields.io/packagist/v/kerustudio/whatsapp-flows-crypto-php.svg)](https://packagist.org/packages/kerustudio/whatsapp-flows-crypto-php)
[![License](https://img.shields.io/packagist/l/kerustudio/whatsapp-flows-crypto-php.svg)](LICENSE)

Framework-agnostic PHP library for the cryptography of a [WhatsApp Flows data endpoint](https://developers.facebook.com/docs/whatsapp/flows/guides/implementingyourflowendpoint):

- decrypt incoming requests (RSA-OAEP-SHA256 + AES-128-GCM),
- encrypt responses (AES-128-GCM with the flipped initialization vector),
- verify the `X-Hub-Signature-256` request signature, including during app secret rotation,
- generate and load RSA key pairs,
- map every failure to the HTTP status code WhatsApp expects,
- simulate the WhatsApp client in your tests.

> An open-source community package by [Keru Studios](https://github.com/kerustudio), built for Meta's official WhatsApp Flows.

It does not build, publish or send flows. Using Laravel? See [`kerustudio/laravel-whatsapp-flows-crypto`](https://github.com/kerustudio/laravel-whatsapp-flows-crypto).

## Installation

```bash
composer require kerustudio/whatsapp-flows-crypto-php
```

Requires PHP 8.2+ and `ext-openssl`.

## Generating keys

```php
use KeruStudio\WhatsAppFlowsCrypto\KeyPair;

$keyPair = KeyPair::generate(passphrase: 'optional-passphrase');

$keyPair->publicKeyPem;  // upload this to WhatsApp
$keyPair->privateKeyPem; // store this as a secret
```

Keys are 2048-bit RSA by default. Private keys are exported as PKCS#8, encrypted when a passphrase is given. Keys made by Meta's example key generator (PKCS#1, `DES-EDE3-CBC`) and other PKCS#1 keys load as well.

## Handling a request

```php
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\EndpointException;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\FlowTokenExpired;
use KeruStudio\WhatsAppFlowsCrypto\FlowCipher;
use KeruStudio\WhatsAppFlowsCrypto\SignatureVerifier;

$rawBody = file_get_contents('php://input');

try {
    (new SignatureVerifier($appSecret))->verify($rawBody, $_SERVER['HTTP_X_HUB_SIGNATURE_256'] ?? null);

    $request = FlowCipher::fromPem($privateKeyPem, $passphrase)->decrypt($rawBody);

    if (! $tokens->isValid($request->flowToken)) {
        throw new FlowTokenExpired($request, 'This booking link has expired.');
    }

    $body = match (true) {
        $request->isHealthCheck() => $request->healthCheckResponse(),
        $request->isErrorNotification() => $request->acknowledgedResponse(),
        default => $request->encrypt([
            'screen' => 'APPOINTMENT',
            'data' => ['slots' => $slots],
        ]),
    };

    header('Content-Type: text/plain');
    echo $body;
} catch (FlowTokenExpired $e) {
    http_response_code($e->statusCode());
    header('Content-Type: text/plain');
    echo $e->responseBody();
} catch (EndpointException $e) {
    http_response_code($e->statusCode());
}
```

`DecryptedRequest` exposes `action` (an `Action` enum: `Ping`, `Init`, `Back`, `DataExchange`), `version`, `screen`, `data`, `flowToken` and the full `payload`.

> Pass the **raw** request body to `SignatureVerifier::verify()`. A body that was decoded and re-encoded will not match the signature.

## Error handling

Every exception implements `KeruStudio\WhatsAppFlowsCrypto\Exceptions\FlowCryptoException`. Those WhatsApp has a defined response for extend `EndpointException` and expose `statusCode()`:

| Exception | Status | When | WhatsApp's reaction |
|---|---|---|---|
| `InvalidPayload` | 400 | Missing fields, bad base64, unknown action, non-JSON payload | Generic error |
| `DecryptionFailed` | 421 | The AES key or flow data cannot be decrypted | Re-downloads your public key and retries |
| `FlowTokenExpired` | 427 | Thrown by your code when a flow token is no longer valid; `responseBody()` is the encrypted `error_msg` | Shows the message and disables the CTA |
| `InvalidSignature` | 432 | Missing or mismatching `X-Hub-Signature-256` | Generic error |

Configuration problems (`InvalidPrivateKey`, `MissingAppSecret`, `KeyGenerationFailed`) are not endpoint errors: let them surface as a 500 so you notice them.

## Rotating the app secret

WhatsApp accepts signatures from both the old and new app secret for a transition period. Pass the previous secrets after the current one:

```php
new SignatureVerifier($newAppSecret, $oldAppSecret);
```

## Testing your endpoint

`FlowClient` encrypts and signs requests exactly like the WhatsApp client and decrypts your endpoint's responses:

```php
use KeruStudio\WhatsAppFlowsCrypto\Testing\FlowClient;

$client = new FlowClient($publicKeyPem, appSecret: 'test-secret');

$request = $client->dataExchange('WELCOME', ['branch' => '3'], flowToken: 'token-1');

$responseBody = $yourHttpClient->post('/flows', $request->body, $request->headers());

$client->ping();
$client->init(flowToken: 'token-1');
$client->back();
$client->errorNotification('SERVICE', 'INVALID_SCREEN', 'Unknown screen');

expect($request->decryptResponse($responseBody))->toBe([...]);
```

## Security

- Secrets are marked `#[\SensitiveParameter]` and hidden from `var_dump()`/`print_r()` output.
- Signatures are compared in constant time.
- AES-GCM authentication tags are always checked; a tampered request is rejected with 421.

The signature is an HMAC-SHA256 hex digest of the raw body keyed with the app secret. Unlike Meta's example endpoint, a missing app secret or header never lets a request through.

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/kerustudio/whatsapp-flows-crypto-php/security/advisories/new) rather than public issues.

## Testing

```bash
composer test
```

The suite includes fixtures produced by Node.js `crypto` mirroring Meta's example endpoint in [WhatsApp-Flows-Tools](https://github.com/WhatsApp/WhatsApp-Flows-Tools), and asserts byte-for-byte compatible output, including the encrypted 427 body.

## Credits

Maintained by [Keru Studios](https://github.com/kerustudio).

## License

The MIT License (MIT). See [LICENSE](LICENSE).

## Disclaimer

This is a community package, maintained by Keru Studios. It is not affiliated with, endorsed by or sponsored by Meta Platforms, Inc. WhatsApp and Meta are trademarks of Meta Platforms, Inc.
