<?php

declare(strict_types=1);

use KeruStudio\WhatsAppFlowsCrypto\Exceptions\EndpointException;
use KeruStudio\WhatsAppFlowsCrypto\Exceptions\FlowCryptoException;

arch()->preset()->php();

arch()->preset()->security();

arch('every file declares strict types')
    ->expect('KeruStudio\WhatsAppFlowsCrypto')
    ->toUseStrictTypes();

arch('the core stays framework agnostic')
    ->expect('KeruStudio\WhatsAppFlowsCrypto')
    ->not->toUse(['Illuminate', 'Laravel', 'Symfony', 'Psr']);

arch('concrete classes are final')
    ->expect('KeruStudio\WhatsAppFlowsCrypto')
    ->classes()
    ->toBeFinal()
    ->ignoring(EndpointException::class);

arch('exceptions share a marker interface')
    ->expect('KeruStudio\WhatsAppFlowsCrypto\Exceptions')
    ->classes()
    ->toImplement(FlowCryptoException::class);

arch('the testing namespace is not used by production code')
    ->expect('KeruStudio\WhatsAppFlowsCrypto\Testing')
    ->toOnlyBeUsedIn('KeruStudio\WhatsAppFlowsCrypto\Testing');
