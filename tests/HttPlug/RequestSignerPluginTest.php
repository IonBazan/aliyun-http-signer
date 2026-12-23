<?php

declare(strict_types=1);

namespace IonBazan\AliyunSigner\Tests\HttPlug;

use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Http\Client\Common\Plugin\RedirectPlugin;
use Http\Client\Common\PluginClient;
use Http\Client\Promise\HttpFulfilledPromise;
use Http\Promise\Promise;
use IonBazan\AliyunSigner\HttPlug\RequestSignerPlugin;
use IonBazan\AliyunSigner\Key;
use IonBazan\AliyunSigner\RequestSigner;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

class RequestSignerPluginTest extends TestCase
{
    public function testPluginCallsSigner(): void
    {
        $signer = $this->createMock(RequestSigner::class);
        $plugin = new RequestSignerPlugin($signer);
        $verify = function (RequestInterface $request): Promise {
            return new HttpFulfilledPromise(
                $this->createMock(ResponseInterface::class)
            );
        };

        $request = $this->createMock(RequestInterface::class);
        $signer->expects($this->once())
            ->method('signRequest')
            ->with($request);

        $plugin->handleRequest($request, $verify, $verify);
    }

    public function testRedirectToOtherHostIsNotSigned(): void
    {
        [$first, $second] = $this->sendRequest('https://other.test/v1/y?id=7', ['api.example.com']);

        $this->assertTrue($first->hasHeader('X-Ca-Signature'));
        $this->assertSame('https://other.test/v1/y?id=7', (string) $second->getUri());
        $this->assertSame([], preg_grep('/^x-ca-/i', array_keys($second->getHeaders())));
        $this->assertFalse($second->hasHeader('Date'));
        $this->assertFalse($second->hasHeader('Content-MD5'));
        $this->assertSame('custom', $second->getHeaderLine('X-Custom'));
    }

    public function testRedirectToSameHostIsSignedAgain(): void
    {
        [$first, $second] = $this->sendRequest('https://api.example.com/v1/y', ['api.example.com']);

        $this->assertSame('https://api.example.com/v1/y', (string) $second->getUri());
        $this->assertSignedAgain($first, $second);
    }

    public function testRedirectToOtherHostIsSignedByDefault(): void
    {
        [$first, $second] = $this->sendRequest('https://other.test/v1/y');

        $this->assertSame('other.test', $second->getUri()->getHost());
        $this->assertSignedAgain($first, $second);
    }

    /**
     * @return RequestInterface[] the original and the redirected request, as received by the client
     */
    private function sendRequest(string $location, ?array $allowedHosts = null): array
    {
        $client = new class([new Response(302, ['Location' => $location]), new Response()]) implements ClientInterface {
            public array $requests = [];

            public function __construct(private array $responses)
            {
            }

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                $this->requests[] = $request;

                return array_shift($this->responses);
            }
        };

        $plugin = new RequestSignerPlugin(new RequestSigner(new Key('1234', '5678')), $allowedHosts);
        (new PluginClient($client, [$plugin, new RedirectPlugin()]))->sendRequest(
            new Request('GET', 'https://api.example.com/v1/x', ['X-Ca-Stage' => 'TEST', 'X-Custom' => 'custom'])
        );

        return $client->requests;
    }

    private function assertSignedAgain(RequestInterface $first, RequestInterface $second): void
    {
        $this->assertTrue($second->hasHeader('X-Ca-Signature'));
        $this->assertNotSame($first->getHeaderLine('X-Ca-Nonce'), $second->getHeaderLine('X-Ca-Nonce'));
        $this->assertNotSame($first->getHeaderLine('X-Ca-Signature'), $second->getHeaderLine('X-Ca-Signature'));
    }
}
