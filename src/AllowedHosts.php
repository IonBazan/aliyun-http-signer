<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner;

use Psr\Http\Message\RequestInterface;

/**
 * @internal
 */
final class AllowedHosts
{
    /**
     * @param string[]|null $allowedHosts
     */
    public static function signRequest(RequestSigner $requestSigner, RequestInterface $request, ?array $allowedHosts): RequestInterface
    {
        if ($allowedHosts === null || self::isAllowed($request, $allowedHosts)) {
            return $requestSigner->signRequest($request);
        }

        // Without a signature, these two were set by the caller
        if ($request->hasHeader(RequestSigner::HEADER_X_CA_SIGNATURE)) {
            $request = $request->withoutHeader(RequestSigner::HEADER_DATE)
                ->withoutHeader(RequestSigner::HEADER_CONTENT_MD5);
        }

        foreach (preg_grep('/^x-ca-/i', array_keys($request->getHeaders())) as $header) {
            $request = $request->withoutHeader($header);
        }

        return $request;
    }

    /**
     * @param string[] $allowedHosts
     */
    private static function isAllowed(RequestInterface $request, array $allowedHosts): bool
    {
        // getPort() returns null for the scheme's default port
        $uri = $request->getUri();
        $host = $uri->getHost().($uri->getPort() !== null ? ':'.$uri->getPort() : '');

        foreach ($allowedHosts as $allowedHost) {
            // Older PSR-7 implementations don't lowercase the host
            if (strcasecmp($host, $allowedHost) === 0) {
                return true;
            }
        }

        return false;
    }
}
