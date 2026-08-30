<?php

declare(strict_types=1);

namespace App\Core\Security;

use App\Models\LoginModel;
use RuntimeException;

final class RememberMe
{
    private const COOKIE_NAME = 'dt_remember';

    private const COOKIE_LIFETIME = 2592000; // 30 days

    private function __construct()
    {
    }

    /**
     * Attempt automatic authentication using the remember-me cookie.
     */
    public static function authenticate(): bool
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new RuntimeException('Remember-me authentication requires an active session.');
        }

        if (($_SESSION['authenticated'] ?? false) === true) {
            return true;
        }

        $token = $_COOKIE[self::COOKIE_NAME] ?? null;

        if (!is_string($token) || $token === '') {
            return false;
        }

        // 32 random bytes = 64 hexadecimal characters.
        if (!preg_match('/\A[a-f0-9]{64}\z/D', $token)) {
            self::forget();

            return false;
        }

        $tokenHash = hash('sha256', $token);
        $model     = new LoginModel();

        $record = $model->findRememberToken($tokenHash);

        if ($record === null) {
            self::forget();

            return false;
        }

        $expiresAt = strtotime((string) ($record['expires_at'] ?? ''));

        if ($expiresAt === false || $expiresAt <= time()) {
            return self::deny($model, $tokenHash);
        }

        $uid = (int) ($record['uid'] ?? 0);

        if ($uid <= 0) {
            self::forget();

            return false;
        }

        $user = $model->findByUid($uid);

        if ($user === null) {
            self::forget();

            return false;
        }

        if (self::normalize($user['status'] ?? '') !== 'active') {
            return self::deny($model, $tokenHash);
        }

        if (self::normalize($user['role_type_status'] ?? '') !== 'active') {
            return self::deny($model, $tokenHash);
        }

        // Session fixation protection.
        if (!session_regenerate_id(true)) {
            throw new RuntimeException('Unable to establish secure session.');
        }

        $_SESSION['authenticated']      = true;
        $_SESSION['uid']                = $uid;
        $_SESSION['username']           = (string) ($user['username'] ?? '');
        $_SESSION['role_type_uid']      = (int) ($user['role_type_uid'] ?? 0);
        $_SESSION['role_type_name']     = (string) ($user['role_type_name'] ?? '');
        $_SESSION['role_type_category'] = self::normalize($user['role_type_category'] ?? '');
        $_SESSION['authenticated_at']   = time();

        Csrf::regenerate();

        // Rotate the remember-me token on every successful use. This keeps a
        // stolen-but-unused cookie's window of validity short, since the old
        // token is invalidated the moment the legitimate user's browser uses it.
        // The delete-old/insert-new pair happens atomically to avoid a window
        // where a concurrent request could see zero or two live tokens.
        self::issueToken($model, $uid, $tokenHash);

        return true;
    }

    /**
     * Delete the remember-me cookie.
     */
    public static function forget(): void
    {
        setcookie(self::COOKIE_NAME, '', [
            'expires'  => time() - 3600,
            'path'     => '/',
            'domain'   => '',
            'secure'   => self::isHttps(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        unset($_COOKIE[self::COOKIE_NAME]);
    }

    /**
     * Invalidates the stored token, clears the cookie, and reports failure.
     * Centralizes the "reject this token" path used by every failure branch
     * that has already loaded a (now-suspect) stored token.
     */
    private static function deny(LoginModel $model, string $tokenHash): bool
    {
        $model->deleteRememberToken($tokenHash);
        self::forget();

        return false;
    }

    /**
     * Generates a new remember-me token, persists its hash, and sets the
     * cookie. If $oldTokenHash is given, that specific token is replaced
     * atomically; otherwise any existing tokens for the account are cleared.
     */
    private static function issueToken(LoginModel $model, int $uid, ?string $oldTokenHash = null): void
    {
        $token     = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $token);
        $expiresAt = date('Y-m-d H:i:s', time() + self::COOKIE_LIFETIME);

        $model->replaceRememberToken($uid, $tokenHash, $expiresAt, $oldTokenHash);

        setcookie(self::COOKIE_NAME, $token, [
            'expires'  => time() + self::COOKIE_LIFETIME,
            'path'     => '/',
            'domain'   => '',
            'secure'   => self::isHttps(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    private static function normalize(mixed $value): string
    {
        return strtolower(trim((string) $value));
    }

    private static function isHttps(): bool
    {
        return isset($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off';
    }
}