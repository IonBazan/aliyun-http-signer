<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner\Tests\Gateway;

use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Utils;
use IonBazan\AliyunSigner\Digest\DigestInterface;
use IonBazan\AliyunSigner\Digest\HmacSHA1Digest;
use IonBazan\AliyunSigner\Digest\HmacSHA256Digest;
use IonBazan\AliyunSigner\Guzzle\RequestSignerMiddleware;
use IonBazan\AliyunSigner\Key;
use IonBazan\AliyunSigner\RequestSigner;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

class RequestSignerGatewayTest extends TestCase
{
    private const KEY = 'test-key';
    private const SECRET = 'test-secret';

    #[DataProvider('validRequestDataProvider')]
    public function testGatewayAcceptsSignedRequest(string $method, string $uri, array $options = []): void
    {
        foreach ([new HmacSHA1Digest(), new HmacSHA256Digest()] as $digest) {
            $response = $this->createClient($this->createStack($digest))->request($method, $uri, $options);

            $this->assertResponse(200, '', $response);
        }
    }

    public static function validRequestDataProvider(): array
    {
        return [
            'no query' => ['GET', '/v1/products'],
            'unsorted query' => ['GET', '/v1/products?size=10&page=2&category=5'],
            'percent-encoded query' => ['GET', '/v1/products?name=a%26b%3Dc%2Fd&filter%5Bid%5D=1'],
            'UTF-8 query' => ['GET', '/v1/products?name=%E4%B8%AD%E6%96%87&city=Krak%C3%B3w'],
            'encoded path' => ['GET', '/v1/products/caf%C3%A9%20au%2Flait?page=2'],
            'form body merged with query' => ['POST', '/v1/products?size=10&category=5', ['form_params' => ['page' => '2', 'name' => 'a&b=c', 'brand' => '中文']]],
            'JSON body' => ['POST', '/v1/products?size=10&category=5', ['json' => ['name' => 'test', 'price' => 10]]],
        ];
    }

    #[DataProvider('bodyDataProvider')]
    public function testGatewayAcceptsRetriedPost(array $options): void
    {
        $history = [];
        $stack = HandlerStack::create();
        $stack->push(Middleware::retry(static fn (int $retries): bool => $retries < 1, static fn (): int => 0));
        $stack->push(new RequestSignerMiddleware(new RequestSigner(new Key(self::KEY, self::SECRET))));
        $stack->push(Middleware::history($history));

        $this->createClient($stack)->request('POST', '/v1/products?size=10', $options);

        $this->assertCount(2, $history);
        $this->assertResponse(200, '', $history[0]['response']);
        $this->assertResponse(200, '', $history[1]['response']);
        $this->assertSame(
            $history[0]['request']->getHeaderLine('Content-MD5'),
            $history[1]['request']->getHeaderLine('Content-MD5')
        );
    }

    public static function bodyDataProvider(): array
    {
        return [
            'JSON body' => [['json' => ['name' => 'test']]],
            'form body' => [['form_params' => ['name' => 'test']]],
        ];
    }

    #[DataProvider('tamperedBodyDataProvider')]
    public function testGatewayRejectsTamperedBody(array $options, string $tamperedBody, string $expectedError): void
    {
        $stack = $this->createStack();
        $stack->push(Middleware::mapRequest(
            static fn (RequestInterface $request): RequestInterface => $request->withBody(Utils::streamFor($tamperedBody))
        ));

        $response = $this->createClient($stack)->request('POST', '/v1/products', $options);

        $this->assertResponse(400, $expectedError, $response);
    }

    public static function tamperedBodyDataProvider(): array
    {
        return [
            'JSON body' => [['json' => ['name' => 'test']], '{"name":"evil"}', 'Invalid Content-MD5'],
            'form body' => [['form_params' => ['name' => 'test']], 'name=evil', 'Invalid Signature'],
        ];
    }

    public function testGatewayRejectsWrongSecret(): void
    {
        $response = $this->createClient($this->createStack(secret: 'wrong-secret'))->request('GET', '/v1/products');

        $this->assertResponse(400, 'Invalid Signature', $response);
    }

    private function createStack(DigestInterface $digest = new HmacSHA256Digest(), string $secret = self::SECRET): HandlerStack
    {
        $stack = HandlerStack::create();
        $stack->push(new RequestSignerMiddleware(new RequestSigner(new Key(self::KEY, $secret), $digest)));

        return $stack;
    }

    private function createClient(HandlerStack $stack): Client
    {
        return new Client([
            'base_uri' => 'http://127.0.0.1:10000',
            'handler' => $stack,
            'http_errors' => false,
            'timeout' => 10,
        ]);
    }

    private function assertResponse(int $expectedStatus, string $expectedBody, ResponseInterface $response): void
    {
        $body = (string) $response->getBody();
        $message = $body.' '.$response->getHeaderLine('X-Ca-Error-Message');

        $this->assertSame($expectedStatus, $response->getStatusCode(), $message);
        $this->assertSame($expectedBody, $body, $message);
    }
}
