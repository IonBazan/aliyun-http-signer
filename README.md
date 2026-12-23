# Alibaba Cloud API Gateway HTTP Request Signer for PHP

[![Latest version](https://img.shields.io/packagist/v/ion-bazan/aliyun-http-signer.svg)](https://packagist.org/packages/ion-bazan/aliyun-http-signer)
[![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/IonBazan/aliyun-http-signer/php.yml?branch=main)](https://github.com/IonBazan/aliyun-http-signer/actions)
[![PHP version](https://img.shields.io/packagist/php-v/ion-bazan/aliyun-http-signer.svg)](https://packagist.org/packages/ion-bazan/aliyun-http-signer)
[![Codecov](https://img.shields.io/codecov/c/gh/IonBazan/aliyun-http-signer)](https://codecov.io/gh/IonBazan/aliyun-http-signer)
[![Mutation testing badge](https://img.shields.io/endpoint?style=flat&url=https%3A%2F%2Fbadge-api.stryker-mutator.io%2Fgithub.com%2FIonBazan%2Faliyun-http-signer%2Fmaster)](https://dashboard.stryker-mutator.io/reports/github.com/IonBazan/aliyun-http-signer/master)
[![Scrutinizer Code Quality](https://scrutinizer-ci.com/g/IonBazan/aliyun-http-signer/badges/quality-score.png?b=master)](https://scrutinizer-ci.com/g/IonBazan/aliyun-http-signer/?branch=master)
[![Downloads](https://img.shields.io/packagist/dt/ion-bazan/aliyun-http-signer.svg)](https://packagist.org/packages/ion-bazan/aliyun-http-signer)
[![License](https://img.shields.io/packagist/l/ion-bazan/aliyun-http-signer.svg)](https://packagist.org/packages/ion-bazan/aliyun-http-signer)

This library implements [Alibaba Cloud API Gateway request signature](https://www.alibabacloud.com/help/doc-detail/29475.htm) calculation for [PSR-7](https://www.php-fig.org/psr/psr-7/) compatible requests.
It integrates with [Guzzle](https://github.com/guzzle/guzzle) and [HttPlug](https://github.com/php-http/httplug) but can be used with any PSR-7-compatible client.

# Installation
Use [Composer](https://getcomposer.org/) to install the package using:

```bash
composer require ion-bazan/aliyun-http-signer
```

# Usage

## Symfony integration

The easiest way to integrate the package with Symfony is using [GuzzleBundleAliyunSignerPlugin](https://github.com/IonBazan/GuzzleBundleAliyunSignerPlugin) with Guzzle Bundle.

To use it with HttplugBundle or any other Bundle, simply register `RequestSigner`, `Key` and `RequestSignerPlugin` as services and inject the credentials to the `Key` service.

## Sign a PSR-7-compatible API request 

```php
<?php

require_once 'vendor/autoload.php';

use IonBazan\AliyunSigner\Key;
use IonBazan\AliyunSigner\RequestSigner;
use Psr\Http\Message\RequestInterface;

function signRequest(RequestInterface $request): RequestInterface
{
    // Provide credentials
    $appId = '12345678';
    $secret = 'your-app-secret';
    
    // Create signer
    $signer = new RequestSigner(new Key($appId, $secret));

    return $signer->signRequest($request);
}
```

### Request body must be seekable

Signing reads the request body, so `signRequest()` throws an `InvalidArgumentException` if a non-empty body can't be rewound.
Wrap such a body in a seekable stream, like Guzzle's `CachingStream`, or with HttPlug, add `RequestSeekableBodyPlugin` from `php-http/client-common` before `RequestSignerPlugin`.
The plugin doesn't work with pipes, and neither option supports Diactoros' `CallbackStream`. Read those into a string first.

## Sign an API request using Guzzle middleware

```php
<?php

require_once 'vendor/autoload.php';

use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use IonBazan\AliyunSigner\Key;
use IonBazan\AliyunSigner\RequestSigner;
use IonBazan\AliyunSigner\Guzzle\RequestSignerMiddleware;

// Provide credentials
$appId = '12345678';
$secret = 'your-app-secret';

// Create signer and middleware
$signer = new RequestSigner(new Key($appId, $secret));
$middleware = new RequestSignerMiddleware($signer);
$stack = HandlerStack::create();
$stack->push($middleware);

$client = new Client(['handler' => $stack]);
$response = $client->get('https://example.com/api/v1/test');
```

## Sign an API request using HttPlug plugin

```php
<?php

require_once 'vendor/autoload.php';

use Http\Client\Common\PluginClient;
use Http\Discovery\HttpClientDiscovery;
use IonBazan\AliyunSigner\Key;
use IonBazan\AliyunSigner\RequestSigner;
use IonBazan\AliyunSigner\HttPlug\RequestSignerPlugin;

// Provide credentials
$appId = '12345678';
$secret = 'your-app-secret';

// Create signer and plugin
$signer = new RequestSigner(new Key($appId, $secret));
$plugin = new RequestSignerPlugin($signer);
$pluginClient = new PluginClient(
    HttpClientDiscovery::find(),
    [$plugin]
);

$pluginClient->sendRequest($request);
```

## Limit signing to selected hosts

By default, every request that passes through the middleware or plugin is signed, including redirects to other hosts. Pass a list of allowed hosts to only sign requests to your API. This is recommended whenever the client follows redirects, which Guzzle does by default:

```php
$middleware = new RequestSignerMiddleware($signer, ['api.example.com']);
$plugin = new RequestSignerPlugin($signer, ['api.example.com']);
```

Requests to any other host are sent unsigned, without `X-Ca-*` headers. `Date` and `Content-MD5` are also removed if they come from an earlier signature.

Hosts are case-insensitive and must match exactly, so list each subdomain separately. Ports other than the scheme's default must be included, for example `api.example.com:8443`. The scheme isn't checked, so `http` and `https` are both allowed.

The list only works if the middleware or plugin runs again for each redirect. In Guzzle, add the middleware with `$stack->push()` after `HandlerStack::create()`, as shown above. With HttPlug, use `RedirectPlugin` and disable redirects in the underlying client.

If you don't need redirects, you can turn them off in Guzzle instead:

```php
$client = new Client(['handler' => $stack, 'allow_redirects' => false]);
```

# Bugs & issues

If you found a bug, please [open an issue](https://github.com/IonBazan/aliyun-http-signer/issues/new).

Please report security vulnerabilities [privately](https://github.com/IonBazan/aliyun-http-signer/security/advisories/new) instead of opening a public issue.

# Contributing

Please feel free to submit Pull Requests adding new features or fixing bugs.

Please note that code must follow PSR-1, PSR-2, PSR-4 and PSR-7.  
