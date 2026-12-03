<?php

declare(strict_types=1);

namespace KeruStudio\WhatsAppFlowsCrypto\Exceptions;

use KeruStudio\WhatsAppFlowsCrypto\DecryptedRequest;

/**
 * WhatsApp answers HTTP 427 by showing the message to the user and disabling the call to action.
 */
final class FlowTokenExpired extends EndpointException
{
    public function __construct(
        public readonly DecryptedRequest $request,
        string $message = 'This flow is no longer available.',
    ) {
        parent::__construct($message);
    }

    public function statusCode(): int
    {
        return 427;
    }

    /**
     * The encrypted body to send with the 427 status, as WhatsApp's reference endpoint does.
     */
    public function responseBody(): string
    {
        return $this->request->encrypt(['error_msg' => $this->getMessage()]);
    }
}
