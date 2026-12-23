<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner\Tests;

use DateTime;
use DateTimeZone;
use GuzzleHttp\Psr7\NoSeekStream;
use InvalidArgumentException;
use IonBazan\AliyunSigner\Digest\DigestInterface;
use IonBazan\AliyunSigner\Key;
use IonBazan\AliyunSigner\RequestSigner;
use Laminas\Diactoros\CallbackStream;
use Laminas\Diactoros\Request;
use Laminas\Diactoros\StreamFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\StreamInterface;

class RequestSignerTest extends TestCase
{
    #[DataProvider('requestDataProvider')]
    public function testRequestMessageSignature(RequestInterface $request, string $nonce, string $expectedMessage, string $bodyMd5 = ''): void
    {
        $digest = $this->createMock(DigestInterface::class);
        $digest->expects($this->once())
            ->method('sign')
            ->with($expectedMessage, '5678')
            ->willReturn('dummy-signature');

        $digest->expects($this->once())->method('getMethod')->willReturn('HmacSHA256');

        $requestSigner = new RequestSigner(new Key('1234', '5678'), $digest);
        $signedRequest = $requestSigner->signRequest($request, new DateTime('2020-04-28'), $nonce);

        $this->assertSignedRequest(
            $signedRequest,
            $nonce,
            1588032000000,
            'dummy-signature',
            $bodyMd5
        );
    }

    public static function requestDataProvider(): array
    {
        $streamFactory = new StreamFactory();

        return [
            'GET with empty body and no query string' => [
                new Request(
                    'https://example.com/v1.0/category/123/products',
                    'get',
                    'php://memory',
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    GET
                    */*

                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /v1.0/category/123/products
                    MESSAGE,
            ],
            'POST with JSON body query string' => [
                new Request(
                    'https://example.com/v1.0/category/123/products?page=10',
                    'post',
                    $streamFactory->createStream(json_encode(['hello' => 'world'])),
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    POST
                    */*
                    +8JLzHoXlHWPwTJ/z+va9g==
                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /v1.0/category/123/products?page=10
                    MESSAGE,
                '+8JLzHoXlHWPwTJ/z+va9g==',
            ],
            'GET with unsorted query string' => [
                new Request(
                    'https://example.com/p?b=2&a=1',
                    'GET',
                    'php://memory',
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    GET
                    */*

                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?a=1&b=2
                    MESSAGE,
            ],
            'GET with numeric and repeated query keys' => [
                new Request(
                    'https://example.com/p?b=2&a=2&9=y&10=x&a=1',
                    'GET',
                    'php://memory',
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    GET
                    */*

                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?10=x&9=y&a=2&b=2
                    MESSAGE,
            ],
            'GET with encoded separators in query value' => [
                new Request(
                    'https://example.com/p?q=x%26b%3Dc&p=1',
                    'GET',
                    'php://memory',
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    GET
                    */*

                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?p=1&q=x&b=c
                    MESSAGE,
            ],
            'POST with form body and query string' => [
                new Request(
                    'https://example.com/p?z=1',
                    'POST',
                    $streamFactory->createStream('b=2&a=1'),
                    ['Accept' => '*/*', 'Content-Type' => 'application/x-www-form-urlencoded']
                ),
                'test-nonce',
                <<<MESSAGE
                    POST
                    */*

                    application/x-www-form-urlencoded
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?a=1&b=2&z=1
                    MESSAGE,
            ],
            'POST with form body and no query string' => [
                new Request(
                    'https://example.com/p',
                    'POST',
                    $streamFactory->createStream('b=2&a=1'),
                    ['Accept' => '*/*', 'Content-Type' => 'application/x-www-form-urlencoded']
                ),
                'test-nonce',
                <<<MESSAGE
                    POST
                    */*

                    application/x-www-form-urlencoded
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?a=1&b=2
                    MESSAGE,
            ],
            'POST with form body and content type parameters' => [
                new Request(
                    'https://example.com/p?z=1',
                    'POST',
                    $streamFactory->createStream('b=2&a=1'),
                    ['Accept' => '*/*', 'Content-Type' => 'Application/X-WWW-Form-Urlencoded ; charset=UTF-8']
                ),
                'test-nonce',
                <<<MESSAGE
                    POST
                    */*

                    Application/X-WWW-Form-Urlencoded ; charset=UTF-8
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?a=1&b=2&z=1
                    MESSAGE,
            ],
            'POST with encoded separators in form value' => [
                new Request(
                    'https://example.com/p?c=3',
                    'POST',
                    $streamFactory->createStream('d=x%26b%3D1+2&a=1'),
                    ['Accept' => '*/*', 'Content-Type' => 'application/x-www-form-urlencoded']
                ),
                'test-nonce',
                <<<MESSAGE
                    POST
                    */*

                    application/x-www-form-urlencoded
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?a=1&c=3&d=x&b=1 2
                    MESSAGE,
            ],
            'GET with repeated key in different encodings' => [
                new Request(
                    'https://example.com/p?i%64=1&id=2',
                    'GET',
                    'php://memory',
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    GET
                    */*

                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?id=1
                    MESSAGE,
            ],
            'GET with distinct and repeated array keys' => [
                new Request(
                    'https://example.com/p?id[1]=b&id[0]=a&id[0]=c',
                    'GET',
                    'php://memory',
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    GET
                    */*

                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?id[0]=a&id[1]=b
                    MESSAGE,
            ],
            'POST with the same key in form body and query string' => [
                new Request(
                    'https://example.com/p?a=query',
                    'POST',
                    $streamFactory->createStream('a=form&b=1&b=2'),
                    ['Accept' => '*/*', 'Content-Type' => 'application/x-www-form-urlencoded']
                ),
                'test-nonce',
                <<<MESSAGE
                    POST
                    */*

                    application/x-www-form-urlencoded
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /p?a=query&b=1
                    MESSAGE,
            ],
            'GET with empty path' => [
                new Request(
                    'https://example.com?a=1',
                    'GET',
                    'php://memory',
                    ['Accept' => '*/*', 'Content-Type' => 'application/json']
                ),
                'test-nonce',
                <<<MESSAGE
                    GET
                    */*

                    application/json
                    Tue, 28 Apr 2020 00:00:00 GMT
                    x-ca-key:1234
                    x-ca-nonce:test-nonce
                    x-ca-signature-method:HmacSHA256
                    x-ca-timestamp:1588032000000
                    /?a=1
                    MESSAGE,
            ],
        ];
    }

    public function testFormBodyIsReadableAfterSigning(): void
    {
        $requestSigner = new RequestSigner(new Key('1234', '5678'));
        $request = new Request(
            'https://example.com/p?z=1',
            'POST',
            (new StreamFactory())->createStream('b=2&a=1'),
            ['Content-Type' => 'application/x-www-form-urlencoded']
        );

        $this->assertSame('b=2&a=1', $requestSigner->signRequest($request)->getBody()->getContents());
    }

    public function testRequestSignatureWithFixedNonceAndDateWithStage(): void
    {
        $requestSigner = new RequestSigner(new Key('1234', '5678'));
        $request = new Request(
            'https://example.com/v1.0/category/123/products?page=10',
            'GET',
            'php://memory',
            [
                'Accept' => '*/*',
                'Content-Type' => 'application/json',
                'X-Ca-Stage' => 'test',
            ]
        );
        $signedRequest = $requestSigner->signRequest($request, new DateTime('2020-04-30'), '');
        $this->assertSignedRequest(
            $signedRequest,
            '',
            1588204800000,
            'yIHfw2kU986NsOD+TynOqwkvPT6IWgMobUJ4jgPGkiw=',
            '',
            'x-ca-key,x-ca-nonce,x-ca-signature-method,x-ca-stage,x-ca-timestamp'
        );
    }

    public function testRequestSignatureWithFixedNonceAndDateWithCustomHeaders(): void
    {
        $requestSigner = new RequestSigner(new Key('1234', '5678'));
        $requestSigner->setSignatureHeaders([]);
        $requestSigner->addSignatureHeader('X-Custom');
        $request = new Request(
            'https://example.com/v1.0/category/123/products?page=10',
            'GET',
            'php://memory',
            ['Accept' => '*/*', 'Content-Type' => 'application/json', 'X-Custom' => 'value']
        );
        $signedRequest = $requestSigner->signRequest($request, new DateTime('2020-04-30'), '');
        $this->assertSignedRequest(
            $signedRequest,
            '',
            1588204800000,
            '3xwmVpANo31XF82JRw+l5mWux2ynD8p7K3sJdplTjGw=',
            '',
            'x-custom'
        );
    }

    public function testReservedHeadersAreNotSigned(): void
    {
        $digest = $this->createMock(DigestInterface::class);
        $digest->method('getMethod')->willReturn('HmacSHA256');
        $digest->expects($this->once())
            ->method('sign')
            ->with(<<<MESSAGE
                GET
                */*

                application/json
                Tue, 28 Apr 2020 00:00:00 GMT
                x-custom:value
                /p
                MESSAGE, '5678')
            ->willReturn('dummy-signature');

        $requestSigner = new RequestSigner(new Key('1234', '5678'), $digest);
        $requestSigner->setSignatureHeaders(['Accept', 'Content-MD5', 'content-type', 'X-Custom']);
        $requestSigner->addSignatureHeader('Date');
        $requestSigner->addSignatureHeader('X-Ca-Signature');
        $requestSigner->addSignatureHeader('X-Ca-Signature-Headers');
        $request = new Request(
            'https://example.com/p',
            'GET',
            'php://memory',
            [
                'Accept' => '*/*',
                'Content-Type' => 'application/json',
                'X-Custom' => 'value',
                'X-Ca-Signature' => 'old-signature',
                'X-Ca-Signature-Headers' => 'x-ca-key',
            ]
        );

        $signedRequest = $requestSigner->signRequest($request, new DateTime('2020-04-28'));

        $this->assertSame('x-custom', $signedRequest->getHeaderLine('X-Ca-Signature-Headers'));
    }

    public function testHeadersLineIsOmittedWhenNoHeadersAreSigned(): void
    {
        $digest = $this->createMock(DigestInterface::class);
        $digest->method('getMethod')->willReturn('HmacSHA256');
        $digest->expects($this->once())
            ->method('sign')
            ->with(<<<MESSAGE
                GET
                */*

                application/json
                Tue, 28 Apr 2020 00:00:00 GMT
                /p
                MESSAGE, '5678')
            ->willReturn('dummy-signature');

        $requestSigner = new RequestSigner(new Key('1234', '5678'), $digest);
        $requestSigner->setSignatureHeaders([]);
        $request = new Request(
            'https://example.com/p',
            'GET',
            'php://memory',
            ['Accept' => '*/*', 'Content-Type' => 'application/json']
        );

        $signedRequest = $requestSigner->signRequest($request, new DateTime('2020-04-28'));

        $this->assertSame('', $signedRequest->getHeaderLine('X-Ca-Signature-Headers'));
    }

    public function testRequestSignatureWithGeneratedNonceAndDate(): void
    {
        $requestSigner = new RequestSigner(new Key('1234', '5678'));
        $request = new Request(
            'https://example.com/v1.0/category/123/products?page=10',
            'GET',
            'php://memory',
            ['Accept' => '*/*', 'Content-Type' => 'application/json']
        );
        $signedRequest1 = $requestSigner->signRequest($request);
        usleep(2000);
        $signedRequest2 = $requestSigner->signRequest($request);

        $this->assertHeadersVary(
            $signedRequest1,
            $signedRequest2,
            [
                'X-Ca-Signature',
                'X-Ca-Nonce',
                'X-Ca-Timestamp',
            ]
        );

        $this->assertSame('1234', $signedRequest1->getHeaderLine('X-Ca-Key'));
        $this->assertSame('1234', $signedRequest2->getHeaderLine('X-Ca-Key'));
    }

    protected function assertSignedRequest(
        RequestInterface $request,
        string $nonce,
        int $timestamp,
        string $signature,
        string $contentMd5 = '',
        string $signatureHeaders = 'x-ca-key,x-ca-nonce,x-ca-signature-method,x-ca-timestamp',
    ): void {
        $this->assertSame($signature, $request->getHeaderLine('X-Ca-Signature'));
        $this->assertTrue($request->hasHeader('X-Ca-Nonce'));
        $this->assertSame($nonce, $request->getHeaderLine('X-Ca-Nonce'));
        $this->assertSame('1234', $request->getHeaderLine('X-Ca-Key'));
        $this->assertSame((string) $timestamp, $request->getHeaderLine('X-Ca-Timestamp'));
        $this->assertSame((new DateTime('@'. ($timestamp/1000)))->format('D, d M Y H:i:s \G\M\T'), $request->getHeaderLine('Date'));
        $this->assertSame('HmacSHA256', $request->getHeaderLine('X-Ca-Signature-Method'));
        $this->assertTrue($request->hasHeader('Content-MD5'));
        $this->assertSame($contentMd5, $request->getHeaderLine('Content-MD5'));
        $this->assertSame($signatureHeaders, $request->getHeaderLine('X-Ca-Signature-Headers'));
    }

    public function testDateIsPresentedInUtc(): void
    {
        $requestSigner = new RequestSigner(new Key('1234', '5678'));
        $request = new Request(
            'https://example.com/v1.0/category/123/products?page=10',
            'GET',
            'php://memory',
            ['Accept' => '*/*', 'Content-Type' => 'application/json']
        );
        $signedRequest = $requestSigner->signRequest($request, new DateTime('2020-04-30 12:00:00', new DateTimeZone('Asia/Singapore')));
        $this->assertSame('Thu, 30 Apr 2020 04:00:00 GMT', $signedRequest->getHeaderLine('Date'));
    }

    public function testSigningTheSameRequestTwiceGivesTheSameContentMd5(): void
    {
        $requestSigner = new RequestSigner(new Key('1234', '5678'));
        $request = $this->createRequestWithBody((new StreamFactory())->createStream('{"a":1}'));

        $this->assertSame('u2y1xo30ZSlByvZSo2by2A==', $requestSigner->signRequest($request)->getHeaderLine('Content-MD5'));
        $this->assertSame('u2y1xo30ZSlByvZSo2by2A==', $requestSigner->signRequest($request)->getHeaderLine('Content-MD5'));
    }

    public function testBodyIsHashedInFullAndRewoundWhenPointerIsAtTheEnd(): void
    {
        $body = (new StreamFactory())->createStream('{"a":1}');
        $body->seek(0, SEEK_END);

        $signedRequest = (new RequestSigner(new Key('1234', '5678')))->signRequest($this->createRequestWithBody($body));

        $this->assertSame('u2y1xo30ZSlByvZSo2by2A==', $signedRequest->getHeaderLine('Content-MD5'));
        $this->assertSame('{"a":1}', $signedRequest->getBody()->getContents());
    }

    public function testBodyLargerThanOneChunkIsHashedInFull(): void
    {
        $contents = str_repeat('0123456789', 250_000);
        $body = (new StreamFactory())->createStream($contents);

        $signedRequest = (new RequestSigner(new Key('1234', '5678')))->signRequest($this->createRequestWithBody($body));

        $this->assertSame(base64_encode(md5($contents, true)), $signedRequest->getHeaderLine('Content-MD5'));
    }

    #[DataProvider('nonSeekableBodyDataProvider')]
    public function testNonSeekableBodyIsRejected(string $contentType, StreamInterface $body): void
    {
        $request = $this->createRequestWithBody($body)->withHeader('Content-Type', $contentType);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Request body must be seekable');

        (new RequestSigner(new Key('1234', '5678')))->signRequest($request);
    }

    public static function nonSeekableBodyDataProvider(): array
    {
        return [
            'JSON body' => ['application/json', new CallbackStream(static fn (): string => '{"a":1}')],
            'form body' => ['application/x-www-form-urlencoded', new CallbackStream(static fn (): string => 'b=2&a=1')],
        ];
    }

    public function testRejectedBodyOfKnownSizeIsNotConsumed(): void
    {
        $body = new NoSeekStream((new StreamFactory())->createStream('{"a":1}'));

        try {
            (new RequestSigner(new Key('1234', '5678')))->signRequest($this->createRequestWithBody($body));
            $this->fail('The body should be rejected');
        } catch (InvalidArgumentException) {
            $this->assertSame('{"a":1}', $body->getContents());
        }
    }

    #[DataProvider('emptyNonSeekableBodyDataProvider')]
    public function testEmptyNonSeekableBodyIsSigned(string $contentType, StreamInterface $body): void
    {
        $request = $this->createRequestWithBody($body)->withHeader('Content-Type', $contentType);

        $signedRequest = (new RequestSigner(new Key('1234', '5678')))->signRequest($request);

        $this->assertNotSame('', $signedRequest->getHeaderLine('X-Ca-Signature'));
        $this->assertSame('', $signedRequest->getHeaderLine('Content-MD5'));
    }

    public static function emptyNonSeekableBodyDataProvider(): array
    {
        return [
            'JSON body of unknown size' => ['application/json', new CallbackStream(static fn (): string => '')],
            'JSON body of known size' => ['application/json', new NoSeekStream((new StreamFactory())->createStream())],
            'form body of unknown size' => ['application/x-www-form-urlencoded', new CallbackStream(static fn (): string => '')],
        ];
    }

    private function createRequestWithBody(StreamInterface $body): RequestInterface
    {
        return new Request('https://example.com/v1.0/products', 'POST', $body);
    }

    protected function assertHeadersVary(RequestInterface $request1, RequestInterface $request2, array $headers): void
    {
        foreach ($headers as $header) {
            $this->assertTrue($request1->hasHeader($header));
            $this->assertTrue($request2->hasHeader($header));
            $this->assertNotEquals($request1->getHeaderLine($header), $request2->getHeaderLine($header));
        }
    }
}
