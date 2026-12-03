<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\KeyPair;

/**
 * @return array<string, mixed>
 */
function metaFixture(): array
{
    static $fixture;

    return $fixture ??= json_decode((string) file_get_contents(__DIR__.'/Fixtures/meta-reference.json'), true, 512, JSON_THROW_ON_ERROR);
}

function testKeyPair(): KeyPair
{
    static $keyPair;

    return $keyPair ??= KeyPair::generate();
}

function otherKeyPair(): KeyPair
{
    static $keyPair;

    return $keyPair ??= KeyPair::generate();
}
