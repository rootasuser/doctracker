<?php

declare(strict_types=1);

namespace App\Core\Security;

use RuntimeException;

final class Csrf
{
    /**
     * Session key containing the CSRF token.
     */
    private const SESSION_KEY = '_csrf_token';

    /**
     * Default form field name.
     */
    private const FIELD_NAME = '_csrf';

    /**
     * Token size in bytes.
     *
     * 32 bytes = 256 bits of cryptographic randomness.
     */
    private const TOKEN_BYTES = 32;

    /**
     * Prevent instantiation.
     */
    private function __construct()
    {
    }

    /**
     * Ensure a secure session is available.
     */
    private static function ensureSession(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new RuntimeException(
                'CSRF protection requires an active session.'
            );
        }
    }

    /**
     * Generate or retrieve the current CSRF token.
     */
    public static function token(): string
    {
        self::ensureSession();

        if (
            !isset($_SESSION[self::SESSION_KEY]) ||
            !is_string($_SESSION[self::SESSION_KEY]) ||
            !self::isValidTokenFormat($_SESSION[self::SESSION_KEY])
        ) {
            $_SESSION[self::SESSION_KEY] = self::generateToken();
        }

        return $_SESSION[self::SESSION_KEY];
    }

    /**
     * Generate a new CSRF token.
     *
     * Useful after authentication state changes.
     */
    public static function regenerate(): string
    {
        self::ensureSession();

        $_SESSION[self::SESSION_KEY] = self::generateToken();

        return $_SESSION[self::SESSION_KEY];
    }

    /**
     * Generate a cryptographically secure token.
     */
    private static function generateToken(): string
    {
        try {
            return bin2hex(
                random_bytes(self::TOKEN_BYTES)
            );
        } catch (\Throwable $exception) {
            throw new RuntimeException(
                'Unable to generate a secure CSRF token.',
                0,
                $exception
            );
        }
    }

    /**
     * Return the CSRF token as a hidden HTML form field.
     */
    public static function field(
        string $name = self::FIELD_NAME
    ): string {
        $token = self::token();

        return sprintf(
            '<input type="hidden" name="%s" value="%s">',
            self::escape($name),
            self::escape($token)
        );
    }

    /**
     * Validate a supplied CSRF token.
     */
    public static function validate(
        ?string $submittedToken
    ): bool {
        self::ensureSession();

        if (
            $submittedToken === null ||
            $submittedToken === '' ||
            !isset($_SESSION[self::SESSION_KEY]) ||
            !is_string($_SESSION[self::SESSION_KEY])
        ) {
            return false;
        }

        $storedToken = $_SESSION[self::SESSION_KEY];

        if (
            !self::isValidTokenFormat($submittedToken) ||
            !self::isValidTokenFormat($storedToken)
        ) {
            return false;
        }

        return hash_equals(
            $storedToken,
            $submittedToken
        );
    }

    /**
     * Validate the request and throw if invalid.
     */
    public static function verify(
        ?string $submittedToken
    ): void {
        if (!self::validate($submittedToken)) {
            self::fail();
        }
    }

    /**
     * Validate CSRF token from the current request.
     */
    public static function verifyRequest(
        string $field = self::FIELD_NAME
    ): void {
        self::ensureSession();

        $method = strtoupper(
            $_SERVER['REQUEST_METHOD'] ?? 'GET'
        );

        /*
         * CSRF protection is primarily required for
         * state-changing HTTP methods.
         */
        if (
            !in_array(
                $method,
                ['POST', 'PUT', 'PATCH', 'DELETE'],
                true
            )
        ) {
            return;
        }

        $token = $_POST[$field] ?? null;

        if (!is_string($token)) {
            self::fail();
        }

        self::verify($token);
    }

    /**
     * Check whether a token has the expected format.
     */
    private static function isValidTokenFormat(
        string $token
    ): bool {
        /*
         * 32 random bytes converted to hexadecimal
         * produces exactly 64 hexadecimal characters.
         */
        return preg_match(
            '/\A[a-f0-9]{64}\z/D',
            $token
        ) === 1;
    }

    /**
     * Escape output for HTML.
     */
    private static function escape(
        string $value
    ): string {
        return htmlspecialchars(
            $value,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
    }

    /**
     * Handle an invalid CSRF request.
     */
    private static function fail(): never
    {
        http_response_code(419);

        /*
         * Do not reveal whether the submitted token,
         * session token, or request structure was incorrect.
         */
        exit('Invalid security token.');
    }
}