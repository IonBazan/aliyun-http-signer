<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner\Tests\Guzzle;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Response;
use IonBazan\AliyunSigner\Guzzle\RequestSignerMiddleware;
use IonBazan\AliyunSigner\Key;
use IonBazan\AliyunSigner\RequestSigner;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

class RequestSignerMiddlewareTest extends TestCase
{
    public function testMiddlewareCallsSigner(): void
    {
        $signer = $this->createMock(RequestSigner::class);
        $response = $this->createMock(ResponseInterface::class);
        $stack = new HandlerStack(new MockHandler([$response]));
        $stack->push(new RequestSignerMiddleware($signer));
        $request = $this->createMock(RequestInterface::class);
        $signer->expects($this->once())
            ->method('signRequest')
            ->with($request);

        $this->assertInstanceOf(PromiseInterface::class, $stack->resolve()($request, []));
    }

    #[DataProvider('allowedHostsProvider')]
    public function testRequestToAllowedHostIsSigned(string $uri, array $allowedHosts): void
    {
        [$request] = $this->sendRequest($uri, [new Response()], $allowedHosts);

        $this->assertTrue($request->hasHeader('X-Ca-Signature'));
    }

    public static function allowedHostsProvider(): array
    {
        return [
            'one of many hosts' => ['https://api.example.com/v1', ['other.example.com', 'api.example.com']],
            'different case' => ['https://API.example.com/v1', ['Api.Example.COM']],
            'explicit default port' => ['https://api.example.com:443/v1', ['api.example.com']],
            'custom port' => ['https://api.example.com:8443/v1', ['api.example.com:8443']],
        ];
    }

    #[DataProvider('otherHostsProvider')]
    public function testRequestToOtherHostIsNotSigned(string $uri, array $allowedHosts): void
    {
        [$request] = $this->sendRequest($uri, [new Response()], $allowedHosts, [
            'x-ca-stage' => 'TEST',
            'X-Ca-Custom' => 'custom',
            'Date' => 'Tue, 28 Apr 2020 00:00:00 GMT',
            'Content-MD5' => 'caller-md5',
            'X-Custom' => 'custom',
        ]);

        $this->assertNoSigningHeaders($request);
        $this->assertSame('Tue, 28 Apr 2020 00:00:00 GMT', $request->getHeaderLine('Date'));
        $this->assertSame('caller-md5', $request->getHeaderLine('Content-MD5'));
        $this->assertSame('custom', $request->getHeaderLine('X-Custom'));
    }

    public static function otherHostsProvider(): array
    {
        return [
            'other host' => ['https://other.test/v1', ['api.example.com']],
            'subdomain' => ['https://sub.api.example.com/v1', ['api.example.com']],
            'user info' => ['https://api.example.com@other.test/v1', ['api.example.com']],
            'port not in the list' => ['https://api.example.com:8443/v1', ['api.example.com']],
            'different port' => ['https://api.example.com:8443/v1', ['api.example.com:9443']],
            'empty list' => ['https://api.example.com/v1', []],
        ];
    }

    public function testRedirectToOtherHostIsNotSigned(): void
    {
        [$first, $second] = $this->sendRequest(
            'https://api.example.com/v1/x',
            [new Response(302, ['Location' => 'https://other.test/v1/y?id=7']), new Response()],
            ['api.example.com'],
            ['X-Ca-Stage' => 'TEST']
        );

        $this->assertTrue($first->hasHeader('X-Ca-Signature'));
        $this->assertSame('https://other.test/v1/y?id=7', (string) $second->getUri());
        $this->assertNoSigningHeaders($second);
        $this->assertFalse($second->hasHeader('Date'));
        $this->assertFalse($second->hasHeader('Content-MD5'));
    }

    public function testRedirectToSameHostIsSignedAgain(): void
    {
        [$first, $second] = $this->sendRequest(
            'https://api.example.com/v1/x',
            [new Response(302, ['Location' => '/v1/y']), new Response()],
            ['api.example.com']
        );

        $this->assertSame('https://api.example.com/v1/y', (string) $second->getUri());
        $this->assertTrue($second->hasHeader('X-Ca-Signature'));
        $this->assertNotSame($first->getHeaderLine('X-Ca-Nonce'), $second->getHeaderLine('X-Ca-Nonce'));
        $this->assertNotSame($first->getHeaderLine('X-Ca-Signature'), $second->getHeaderLine('X-Ca-Signature'));
    }

    public function testRedirectToOtherHostIsSignedByDefault(): void
    {
        [$first, $second] = $this->sendRequest(
            'https://api.example.com/v1/x',
            [new Response(302, ['Location' => 'https://other.test/v1/y']), new Response()]
        );

        $this->assertSame('other.test', $second->getUri()->getHost());
        $this->assertTrue($second->hasHeader('X-Ca-Signature'));
        $this->assertNotSame($first->getHeaderLine('X-Ca-Nonce'), $second->getHeaderLine('X-Ca-Nonce'));
    }

    /**
     * @return RequestInterface[] requests received by the handler
     */
    private function sendRequest(string $uri, array $responses, ?array $allowedHosts = null, array $headers = []): array
    {
        $history = [];
        $stack = HandlerStack::create(new MockHandler($responses));
        $stack->push(new RequestSignerMiddleware(new RequestSigner(new Key('1234', '5678')), $allowedHosts));
        $stack->push(Middleware::history($history));

        (new Client(['handler' => $stack]))->request('GET', $uri, ['headers' => $headers]);

        return array_column($history, 'request');
    }

    private function assertNoSigningHeaders(RequestInterface $request): void
    {
        $this->assertSame([], preg_grep('/^x-ca-/i', array_keys($request->getHeaders())));
    }
}
