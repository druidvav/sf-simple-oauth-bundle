<?php

/*
 * This file is part of the HWIOAuthBundle package.
 *
 * (c) Hardware Info <opensource@hardware.info>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Druidvav\SimpleOauthBundle\OAuth\ResourceOwner;

use Druidvav\SimpleOauthBundle\OAuth\OAuthToken;
use Druidvav\SimpleOauthBundle\Security\OAuthErrorHandler;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\OptionsResolver\OptionsResolver;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * AppleResourceOwner.
 *
 * @author Geoffrey Bachelet <geoffrey.bachelet@gmail.com>
 * @author Josip Letica <leticajosip.09@gmail.com>
 *
 * @final since 1.4
 */
class AppleResourceOwner extends GenericOAuth2ResourceOwner
{
    private const ISSUER = 'https://appleid.apple.com';
    private const JWKS_URL = self::ISSUER.'/auth/keys';
    private const ID_TOKEN_ALGORITHM = 'RS256';

    /**
     * {@inheritdoc}
     */
    protected $paths = [
        'identifier' => 'sub',
        'firstname' => 'firstName',
        'lastname' => 'lastName',
        'email' => 'email',
    ];

    /**
     * {@inheritdoc}
     */
    public function getAuthorizationUrl($redirectUri, array $extraParameters = [])
    {
        return parent::getAuthorizationUrl($redirectUri, array_merge([
            'response_mode' => $this->options['response_mode'],
        ], $extraParameters));
    }

    /**
     * {@inheritdoc}
     *
     * If the authorization request used a nonce, pass that expected value in $extraParameters['nonce'].
     */
    public function getUserInformation(array $accessToken, array $extraParameters = [])
    {
        $data = $this->verifyIdToken($accessToken['id_token'] ?? null, $extraParameters);
        $data = array_replace($data, self::getNames($accessToken));

        try {
            $content = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        } catch (\JsonException $exception) {
            throw new AuthenticationException('Invalid Apple ID token.');
        }

        $response = $this->getUserResponse();
        $response->setData($content);
        $response->setResourceOwner($this);
        $response->setOAuthToken(new OAuthToken($accessToken));

        return $response;
    }

    /**
     * {@inheritdoc}
     */
    public function getAccessToken(Request $request, $redirectUri, array $extraParameters = [])
    {
        OAuthErrorHandler::handleOAuthError($request);

        $parameters = array_merge([
            'code' => $request->request->get('code'),
            'grant_type' => 'authorization_code',
            'client_id' => $this->options['client_id'],
            'client_secret' => $this->options['client_secret'],
            'redirect_uri' => $redirectUri,
        ], $extraParameters);

        $response = $this->doGetTokenRequest($this->options['access_token_url'], $parameters);
        $response = $this->getResponseContent($response);
        $this->validateResponseContent($response);
        $user = $request->request->all()['user'] ?? null;
        $userInfo = \is_string($user) ? json_decode($user, true) : null;
        $name = $userInfo['name'] ?? null;

        if (\is_array($name)) {
            $response = array_replace($response, self::getNames($name));
        }

        return $response;
    }

    /**
     * {@inheritdoc}
     */
    public function refreshAccessToken($refreshToken, array $extraParameters = [])
    {
        $parameters = [];
        $parameters['client_id'] = $this->options['client_id'];
        $parameters['client_secret'] = $this->options['client_secret'];

        return parent::refreshAccessToken($refreshToken, array_merge($parameters, $extraParameters));
    }

    /**
     * {@inheritdoc}
     */
    public function handles(Request $request)
    {
        return $request->request->has('code');
    }

    /**
     * {@inheritdoc}
     */
    protected function configureOptions(OptionsResolver $resolver)
    {
        parent::configureOptions($resolver);

        $resolver->setDefaults([
            'authorization_url' => 'https://appleid.apple.com/auth/authorize',
            'access_token_url' => 'https://appleid.apple.com/auth/token',
            'revoke_token_url' => '',
            'infos_url' => '',
            'use_commas_in_scope' => false,
            'display' => null,
            'scope' => 'name email',
            'appsecret_proof' => false,
            'response_mode' => 'form_post',
        ]);
    }

    private function verifyIdToken($idToken, array $extraParameters): array
    {
        if (!\is_string($idToken) || !preg_match('/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/', $idToken)) {
            throw new AuthenticationException('Invalid Apple ID token.');
        }

        try {
            // Read only the unverified header to select a key from Apple's JWKS.
            [$encodedHeader] = explode('.', $idToken, 2);
            $header = JWT::jsonDecode(JWT::urlsafeB64Decode($encodedHeader));
            $keyId = $header->kid ?? null;
            if (self::ID_TOKEN_ALGORITHM !== ($header->alg ?? null) || !\is_string($keyId) || '' === $keyId) {
                throw new \UnexpectedValueException('Invalid Apple ID token header.');
            }

            $claims = JWT::decode($idToken, $this->getSigningKey($keyId));
        } catch (\Exception | \TypeError $exception) {
            // JWT and transport exceptions can include unverified or sensitive data.
            throw new AuthenticationException('Invalid Apple ID token.');
        }

        $now = time();
        $audience = $claims->aud ?? null;
        $issuedAt = $claims->iat ?? null;
        $expiresAt = $claims->exp ?? null;
        if (self::ISSUER !== ($claims->iss ?? null)
            || !\is_string($audience) || '' === $audience || $this->options['client_id'] !== $audience
            || !\is_string($claims->sub ?? null) || '' === trim($claims->sub)
            || !\is_int($issuedAt) || $issuedAt <= 0 || $issuedAt > $now
            || !\is_int($expiresAt) || $expiresAt <= $now
        ) {
            throw new AuthenticationException('Invalid Apple ID token.');
        }

        if (\array_key_exists('nonce', $extraParameters)) {
            $expectedNonce = $extraParameters['nonce'];
            $nonce = $claims->nonce ?? null;
            if (!\is_string($expectedNonce) || '' === $expectedNonce || !\is_string($nonce) || !hash_equals($expectedNonce, $nonce)) {
                throw new AuthenticationException('Invalid Apple ID token.');
            }
        }

        return (array) $claims;
    }

    private function getSigningKey(string $keyId): Key
    {
        $response = $this->guzzle->request('GET', self::JWKS_URL, [
            'allow_redirects' => false,
            'http_errors' => false,
            'verify' => true,
            'connect_timeout' => 2,
            'timeout' => 5,
        ]);

        if (200 !== $response->getStatusCode()) {
            throw new \UnexpectedValueException('Unable to load Apple public keys.');
        }

        $jwks = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        if (!\is_array($jwks['keys'] ?? null)) {
            throw new \UnexpectedValueException('Invalid Apple public key set.');
        }

        $matches = array_values(array_filter($jwks['keys'], static function ($key) use ($keyId) {
            return \is_array($key) && $keyId === ($key['kid'] ?? null);
        }));

        if (1 !== \count($matches)) {
            throw new \UnexpectedValueException('Apple signing key is missing or ambiguous.');
        }

        $jwk = $matches[0];
        if ('RSA' !== ($jwk['kty'] ?? null)
            || self::ID_TOKEN_ALGORITHM !== ($jwk['alg'] ?? self::ID_TOKEN_ALGORITHM)
            || 'sig' !== ($jwk['use'] ?? 'sig')
        ) {
            throw new \UnexpectedValueException('Invalid Apple signing key.');
        }

        return JWK::parseKey($jwk, self::ID_TOKEN_ALGORITHM);
    }

    private static function getNames(array $data): array
    {
        $names = [];
        foreach (['firstName', 'lastName'] as $field) {
            if (\is_string($data[$field] ?? null) && '' !== trim($data[$field])) {
                $names[$field] = $data[$field];
            }
        }

        return $names;
    }
}
