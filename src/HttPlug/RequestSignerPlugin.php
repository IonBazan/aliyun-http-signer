<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner\HttPlug;

use Http\Client\Common\Plugin;
use Http\Promise\Promise;
use IonBazan\AliyunSigner\AllowedHosts;
use IonBazan\AliyunSigner\RequestSigner;
use Psr\Http\Message\RequestInterface;

class RequestSignerPlugin implements Plugin
{
    /**
     * @param string[]|null $allowedHosts hosts to sign requests for, with the port unless it's the scheme's default; null signs all requests
     */
    public function __construct(
        protected readonly RequestSigner $requestSigner,
        protected readonly ?array $allowedHosts = null,
    ) {
    }

    public function handleRequest(RequestInterface $request, callable $next, callable $first): Promise
    {
        $request = AllowedHosts::signRequest($this->requestSigner, $request, $this->allowedHosts);

        return $next($request);
    }
}
