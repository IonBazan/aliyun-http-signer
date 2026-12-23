<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner\Guzzle;

use Closure;
use IonBazan\AliyunSigner\AllowedHosts;
use IonBazan\AliyunSigner\RequestSigner;
use Psr\Http\Message\RequestInterface;

class RequestSignerMiddleware
{
    /**
     * @param string[]|null $allowedHosts hosts to sign requests for, with the port unless it's the scheme's default; null signs all requests
     */
    public function __construct(
        protected readonly RequestSigner $requestSigner,
        protected readonly ?array $allowedHosts = null,
    ) {
    }

    public function __invoke(callable $handler): Closure
    {
        return function (RequestInterface $request, array $options) use ($handler) {
            $request = AllowedHosts::signRequest($this->requestSigner, $request, $this->allowedHosts);

            return $handler($request, $options);
        };
    }
}
