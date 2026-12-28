<?php

namespace Druidvav\SimpleOauthBundle\Tests\OAuth\ResourceOwner;

use Druidvav\SimpleOauthBundle\OAuth\RequestDataStorageInterface;
use Druidvav\SimpleOauthBundle\OAuth\ResourceOwner\AppleResourceOwner;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\HttpUtils;

final class AppleResourceOwnerTest extends TestCase
{
    private static \OpenSSLAsymmetricKey $signingKey;

    public static function setUpBeforeClass(): void
    {
        self::$signingKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    }

    public function testAccessTokenUsesFormPostParameters(): void
    {
        $resourceOwner = $this->createResourceOwner(new Client());
        $request = Request::create('/callback?code=query-code&user=%7B%7D', 'POST', [
            'code' => 'post-code',
            'user' => json_encode([
                'name' => [
                    'firstName' => 'Ada',
                    'lastName' => 'Lovelace',
                ],
            ]),
        ]);

        $token = $resourceOwner->getAccessToken($request, 'https://example.com/callback');

        self::assertSame('post-code', $resourceOwner->tokenRequestParameters['code']);
        self::assertSame('Ada', $token['firstName']);
        self::assertSame('Lovelace', $token['lastName']);
    }

    public function testAccessTokenIgnoresInvalidOptionalNameData(): void
    {
        $resourceOwner = $this->createResourceOwner(new Client());

        foreach ([null, ['unexpected'], 'invalid JSON', '{"name":"invalid"}', '{"name":{"firstName":42}}'] as $user) {
            $request = Request::create('/callback', 'POST', ['code' => 'post-code', 'user' => $user]);
            $token = $resourceOwner->getAccessToken($request, 'https://example.com/callback');

            self::assertArrayNotHasKey('firstName', $token);
            self::assertArrayNotHasKey('lastName', $token);
        }

        $request = Request::create('/callback', 'POST', [
            'code' => 'post-code',
            'user' => '{"name":{"firstName":"Ada"}}',
        ]);
        $token = $resourceOwner->getAccessToken($request, 'https://example.com/callback');

        self::assertSame('Ada', $token['firstName']);
        self::assertArrayNotHasKey('lastName', $token);
    }

    public function testVerifiesSignatureAndReadsCurrentAppleKeySet(): void
    {
        $history = [];
        $otherKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $resourceOwner = $this->createResourceOwnerWithResponses([
            $this->createJwksResponse(
                $this->createJwk($otherKey, 'other-key'),
                $this->createJwk(self::$signingKey, 'apple-key')
            ),
            $this->createJwksResponse($this->createJwk($otherKey, 'rotated-key')),
        ], $history);
        $idToken = JWT::encode($this->createClaims(), self::$signingKey, 'RS256', 'apple-key', [
            'jku' => 'https://example.com/untrusted-keys',
        ]);

        $response = $resourceOwner->getUserInformation([
            'access_token' => 'access-token',
            'id_token' => $idToken,
            'firstName' => 'Ada',
        ]);

        self::assertSame('apple-user', $response->getUsername());
        self::assertSame('email@example.com', $response->getEmail());
        self::assertSame('Ada', $response->getFirstName());
        self::assertNull($response->getLastName());
        self::assertSame('access-token', $response->getAccessToken());

        $rotatedToken = JWT::encode($this->createClaims(), $otherKey, 'RS256', 'rotated-key');
        $rotatedResponse = $resourceOwner->getUserInformation(['access_token' => 'access-token', 'id_token' => $rotatedToken]);

        self::assertSame('apple-user', $rotatedResponse->getUsername());
        self::assertCount(2, $history);
        foreach ($history as $request) {
            self::assertSame('GET', $request['request']->getMethod());
            self::assertSame('https://appleid.apple.com/auth/keys', (string) $request['request']->getUri());
            self::assertFalse($request['options']['allow_redirects']);
            self::assertTrue($request['options']['verify']);
        }
    }

    public function testRejectsInvalidSignedClaims(): void
    {
        foreach ([
            ['iss' => 'https://example.com'],
            ['aud' => 'another-service'],
            ['aud' => ['services-id', 'another-service']],
            ['sub' => null],
            ['sub' => ' '],
            ['sub' => 42],
            ['iat' => null],
            ['iat' => '1000'],
            ['iat' => time() + 120],
            ['iat' => -1],
            ['iat' => time() + 120, 'nbf' => time() - 120],
            ['exp' => null],
            ['exp' => (string) (time() + 120)],
            ['exp' => time() - 1],
        ] as $overrides) {
            $idToken = JWT::encode(array_replace($this->createClaims(), $overrides), self::$signingKey, 'RS256', 'apple-key');
            $resourceOwner = $this->createResourceOwnerWithResponses([
                $this->createJwksResponse($this->createJwk(self::$signingKey, 'apple-key')),
            ]);

            $this->assertIdTokenRejected($resourceOwner, $idToken);
        }
    }

    public function testRejectsInvalidJwtHeaderBeforeFetchingKeys(): void
    {
        $history = [];
        $resourceOwner = $this->createResourceOwnerWithResponses([
            $this->createJwksResponse($this->createJwk(self::$signingKey, 'apple-key')),
        ], $history);

        foreach ([
            null,
            ['not', 'a', 'token'],
            'not-a-token',
            JWT::encode($this->createClaims(), self::$signingKey, 'RS256'),
            JWT::encode($this->createClaims(), self::$signingKey, 'RS384', 'apple-key'),
        ] as $idToken) {
            $this->assertIdTokenRejected($resourceOwner, $idToken);
        }

        self::assertSame([], $history);
    }

    public function testRejectsUntrustedSignaturesAndUnavailableKeys(): void
    {
        $idToken = JWT::encode($this->createClaims(), self::$signingKey, 'RS256', 'apple-key');
        $otherKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $jwk = $this->createJwk(self::$signingKey, 'apple-key');

        foreach ([
            $this->createJwksResponse($this->createJwk($otherKey, 'apple-key')),
            $this->createJwksResponse($this->createJwk(self::$signingKey, 'other-key')),
            $this->createJwksResponse(array_replace($jwk, ['alg' => 'RS384'])),
            $this->createJwksResponse($jwk, $jwk),
            new Response(302, ['Location' => 'https://example.com/untrusted-keys']),
            new Response(503),
            new Response(200, [], 'invalid JSON'),
        ] as $jwksResponse) {
            $resourceOwner = $this->createResourceOwnerWithResponses([$jwksResponse]);

            $this->assertIdTokenRejected($resourceOwner, $idToken);
        }
    }

    public function testChecksExpectedNonceWhenPassedByTheCaller(): void
    {
        $jwksResponse = $this->createJwksResponse($this->createJwk(self::$signingKey, 'apple-key'));
        $resourceOwner = $this->createResourceOwnerWithResponses([$jwksResponse, $jwksResponse, $jwksResponse]);
        $idToken = JWT::encode($this->createClaims() + ['nonce' => 'expected'], self::$signingKey, 'RS256', 'apple-key');
        $response = $resourceOwner->getUserInformation(
            ['access_token' => 'access-token', 'id_token' => $idToken],
            ['nonce' => 'expected']
        );

        self::assertSame('apple-user', $response->getUsername());
        $this->assertIdTokenRejected($resourceOwner, $idToken, ['nonce' => 'wrong']);
        $idTokenWithoutNonce = JWT::encode($this->createClaims(), self::$signingKey, 'RS256', 'apple-key');
        $this->assertIdTokenRejected($resourceOwner, $idTokenWithoutNonce, ['nonce' => 'expected']);
    }

    private function createResourceOwner(Client $client): TestableAppleResourceOwner
    {
        return new TestableAppleResourceOwner(
            $client,
            $this->createStub(HttpUtils::class),
            [
                'client_id' => 'services-id',
                'client_secret' => 'client-secret',
            ],
            'apple',
            $this->createStub(RequestDataStorageInterface::class)
        );
    }

    private function createResourceOwnerWithResponses(array $responses, array &$history = []): TestableAppleResourceOwner
    {
        $handler = HandlerStack::create(new MockHandler($responses));
        $handler->push(Middleware::history($history));

        return $this->createResourceOwner(new Client(['handler' => $handler]));
    }

    private function createClaims(): array
    {
        return [
            'iss' => 'https://appleid.apple.com',
            'aud' => 'services-id',
            'sub' => 'apple-user',
            'iat' => time() - 60,
            'exp' => time() + 300,
            'email' => 'email@example.com',
        ];
    }

    private function createJwk(\OpenSSLAsymmetricKey $key, string $keyId): array
    {
        $rsa = openssl_pkey_get_details($key)['rsa'];

        return [
            'kty' => 'RSA',
            'kid' => $keyId,
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => JWT::urlsafeB64Encode($rsa['n']),
            'e' => JWT::urlsafeB64Encode($rsa['e']),
        ];
    }

    private function createJwksResponse(array ...$keys): Response
    {
        return new Response(200, ['Content-Type' => 'application/json'], json_encode(['keys' => $keys]));
    }

    private function assertIdTokenRejected(AppleResourceOwner $resourceOwner, $idToken, array $extraParameters = []): void
    {
        try {
            $resourceOwner->getUserInformation(['access_token' => 'access-token', 'id_token' => $idToken], $extraParameters);
        } catch (AuthenticationException $exception) {
            self::assertSame('Invalid Apple ID token.', $exception->getMessage());
            self::assertNull($exception->getPrevious());

            return;
        }

        self::fail('An invalid Apple ID token was accepted.');
    }
}

final class TestableAppleResourceOwner extends AppleResourceOwner
{
    public array $tokenRequestParameters = [];

    protected function doGetTokenRequest($url, array $parameters = [])
    {
        $this->tokenRequestParameters = $parameters;

        return new Response(200, [], json_encode([
            'access_token' => 'access-token',
            'id_token' => 'header.payload.signature',
        ]));
    }
}
