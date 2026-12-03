<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Enums;

enum Action: string
{
    case Ping = 'ping';
    case Init = 'INIT';
    case Back = 'BACK';
    case DataExchange = 'data_exchange';
}
