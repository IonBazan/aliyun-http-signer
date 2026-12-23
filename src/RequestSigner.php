<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner;

use DateTime;
use DateTimeInterface;
use DateTimeZone;
use InvalidArgumentException;
use IonBazan\AliyunSigner\Digest\DigestInterface;
use IonBazan\AliyunSigner\Digest\HmacSHA256Digest;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\StreamInterface;
use Ramsey\Uuid\Uuid;

use function in_array;
use function sprintf;

class RequestSigner
{
    public const HEADER_X_CA_SIGNATURE = 'X-Ca-Signature';
    public const HEADER_X_CA_SIGNATURE_METHOD = 'X-Ca-Signature-Method';
    public const HEADER_X_CA_SIGNATURE_HEADERS = 'X-Ca-Signature-Headers';
    public const HEADER_X_CA_TIMESTAMP = 'X-Ca-Timestamp';
    public const HEADER_X_CA_NONCE = 'X-Ca-Nonce';
    public const HEADER_X_CA_KEY = 'X-Ca-Key';
    public const HEADER_X_CA_STAGE = 'X-Ca-Stage';
    public const HEADER_DATE = 'Date';
    public const HEADER_CONTENT_MD5 = 'Content-MD5';

    private const UNSIGNED_HEADERS = [
        'accept',
        'content-md5',
        'content-type',
        'date',
        'x-ca-signature',
        'x-ca-signature-headers',
    ];

    private array $signatureHeaders = [
        self::HEADER_X_CA_KEY,
        self::HEADER_X_CA_NONCE,
        self::HEADER_X_CA_SIGNATURE_METHOD,
        self::HEADER_X_CA_TIMESTAMP,
        self::HEADER_X_CA_STAGE,
    ];

    public function __construct(private readonly Key $key, private readonly DigestInterface $digest = new HmacSHA256Digest())
    {
    }

    public function signRequest(RequestInterface $request, ?DateTimeInterface $date = null, ?string $nonce = null): RequestInterface
    {
        $body = $request->getBody();

        // Checking the size first avoids consuming the body, but it can be unknown or reported as 0 for pipes
        if (!$body->isSeekable() && ($body->getSize() || $body->getContents() !== '')) {
            throw new InvalidArgumentException('Request body must be seekable, because signing reads it before it is sent.');
        }

        $nonce ??= Uuid::uuid4()->toString();

        $date = DateTime::createFromInterface($date ?? new DateTime())->setTimezone(new DateTimeZone('UTC'));
        $timeString = $date->format('D, d M Y H:i:s \G\M\T');

        $contentMd5 = $this->hasFormBody($request) ? '' : $this->getContentMd5($body);

        $request = $request->withHeader(self::HEADER_DATE, $timeString)
            ->withHeader(self::HEADER_CONTENT_MD5, $contentMd5)
            ->withHeader(self::HEADER_X_CA_SIGNATURE_METHOD, $this->digest->getMethod())
            ->withHeader(self::HEADER_X_CA_TIMESTAMP, $date->format('Uv'))
            ->withHeader(self::HEADER_X_CA_KEY, $this->key->id)
            ->withHeader(self::HEADER_X_CA_NONCE, $nonce);

        $headers = $this->getHeadersToSign($request);

        $textToSign = implode("\n", [
            strtoupper($request->getMethod()),
            $request->getHeaderLine('accept'),
            $contentMd5,
            $request->getHeaderLine('content-type'),
            $timeString,
            ...$headers,
            $this->getUrlToSign($request),
        ]);

        $signature = $this->digest->sign($textToSign, $this->key->secret);

        return $request->withHeader(self::HEADER_X_CA_SIGNATURE, $signature)
            ->withHeader(self::HEADER_X_CA_SIGNATURE_HEADERS, implode(',', array_keys($headers)));
    }

    /**
     * @param string[] $headers
     */
    public function setSignatureHeaders(array $headers): void
    {
        $this->signatureHeaders = $headers;
    }

    public function addSignatureHeader(string $header): void
    {
        $this->signatureHeaders[] = $header;
    }

    private function getContentMd5(StreamInterface $body): string
    {
        $context = hash_init('md5');

        if ($body->isSeekable()) {
            $body->rewind();
            while (!$body->eof()) {
                hash_update($context, $body->read(1048576));
            }
            $body->rewind();
        }

        $md5 = hash_final($context, true);

        return $md5 !== md5('', true) ? base64_encode($md5) : '';
    }

    protected function getUrlToSign(RequestInterface $request): string
    {
        $parameters = explode('&', $request->getUri()->getQuery());

        if ($this->hasFormBody($request)) {
            $body = $request->getBody();
            $parameters = array_merge($parameters, explode('&', (string) $body));

            if ($body->isSeekable()) {
                $body->rewind();
            }
        }

        $uniqueParameters = [];
        foreach (array_filter($parameters, static fn (string $parameter): bool => $parameter !== '') as $parameter) {
            // The gateway only signs the first value of a repeated key, and query parameters take precedence over form fields
            $uniqueParameters[urldecode(explode('=', $parameter)[0])] ??= $parameter;
        }
        ksort($uniqueParameters, SORT_STRING);

        $query = implode('&', array_map(urldecode(...), $uniqueParameters));

        $path = $request->getUri()->getPath();

        return ($path !== '' ? $path : '/').($query !== '' ? '?'.$query : '');
    }

    protected function getHeadersToSign(RequestInterface $request): array
    {
        $headersToSign = [];
        foreach ($this->signatureHeaders as $headerName) {
            $headerName = strtolower($headerName);
            if (!in_array($headerName, self::UNSIGNED_HEADERS, true) && $request->hasHeader($headerName)) {
                $headersToSign[$headerName] = sprintf('%s:%s', $headerName, $request->getHeaderLine($headerName));
            }
        }

        ksort($headersToSign);

        return $headersToSign;
    }

    private function hasFormBody(RequestInterface $request): bool
    {
        $mediaType = explode(';', $request->getHeaderLine('content-type'))[0];

        return strtolower(trim($mediaType)) === 'application/x-www-form-urlencoded';
    }
}
