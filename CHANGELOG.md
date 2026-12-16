# Changelog

All notable changes to `kerustudio/whatsapp-flows-crypto-php` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased](https://github.com/kerustudio/whatsapp-flows-crypto-php/compare/v1.0.0...HEAD)

## [v1.0.0](https://github.com/kerustudio/whatsapp-flows-crypto-php/releases/tag/v1.0.0) - 2026-12-06

### Added

- `FlowCipher` to decrypt WhatsApp Flows data endpoint requests (RSA-OAEP-SHA256 + AES-128-GCM).
- `DecryptedRequest::encrypt()` to encrypt responses with the flipped initialization vector.
- `SignatureVerifier` for the `X-Hub-Signature-256` header, with app secret rotation support.
- `KeyPair` and `PrivateKey` to generate and load RSA keys (PKCS#8 and PKCS#1, with or without a passphrase).
- Typed exceptions carrying the HTTP status WhatsApp expects (400, 421, 427, 432); `FlowTokenExpired` provides the encrypted 427 body.
- `Testing\FlowClient` to simulate the WhatsApp client in tests.
