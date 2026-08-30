<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Config\App;
use App\Core\Security\Csrf;
use App\Models\LoginModel;
use RuntimeException;
use Throwable;

final class LogoutController
{
    private LoginModel $loginModel;

    /*
    |--------------------------------------------------------------------------
    | Remember Me Cookie
    |--------------------------------------------------------------------------
    */

    private const REMEMBER_COOKIE = 'dt_remember';

    /*
    |--------------------------------------------------------------------------
    | Constructor
    |--------------------------------------------------------------------------
    */

    public function __construct()
    {
        $this->loginModel = new LoginModel();
    }

    /*
    |--------------------------------------------------------------------------
    | Logout
    |--------------------------------------------------------------------------
    */

    public function logout(): void
    {
        try {

            $method = strtoupper(
                (string) (
                    $_SERVER['REQUEST_METHOD'] ?? 'GET'
                )
            );

            /*
            |--------------------------------------------------------------------------
            | POST Only
            |--------------------------------------------------------------------------
            */

            if ($method !== 'POST') {

                http_response_code(405);

                header('Allow: POST');

                exit('Method Not Allowed');
            }

            /*
            |--------------------------------------------------------------------------
            | CSRF
            |--------------------------------------------------------------------------
            */

            Csrf::verifyRequest();

            /*
            |--------------------------------------------------------------------------
            | Revoke Remember-Me Token
            |--------------------------------------------------------------------------
            */

            $this->revokeRememberToken();

            /*
            |--------------------------------------------------------------------------
            | Destroy Authentication Session
            |--------------------------------------------------------------------------
            */

            $this->destroySession();

            /*
            |--------------------------------------------------------------------------
            | Redirect
            |--------------------------------------------------------------------------
            */

            $this->redirect('/login');

        } catch (Throwable $exception) {

            error_log(
                sprintf(
                    '[DocTracker] Logout error: %s in %s:%d',
                    $exception->getMessage(),
                    $exception->getFile(),
                    $exception->getLine()
                )
            );

            /*
            |--------------------------------------------------------------------------
            | Even if remember-token cleanup fails,
            | attempt to destroy the authentication session.
            |--------------------------------------------------------------------------
            */

            try {
                $this->deleteRememberCookie();
                $this->destroySession();
            } catch (Throwable $cleanupException) {

                error_log(
                    sprintf(
                        '[DocTracker] Logout cleanup error: %s',
                        $cleanupException->getMessage()
                    )
                );
            }

            $this->redirect('/login');
        }
    }

    /*
    |--------------------------------------------------------------------------
    | Revoke Remember-Me Token
    |--------------------------------------------------------------------------
    */

    private function revokeRememberToken(): void
    {
        $token = $_COOKIE[self::REMEMBER_COOKIE] ?? null;

        /*
        |--------------------------------------------------------------------------
        | No Remember-Me Cookie
        |--------------------------------------------------------------------------
        */

        if (!is_string($token) || $token === '') {
            return;
        }

        /*
        |--------------------------------------------------------------------------
        | Validate Token Format
        |--------------------------------------------------------------------------
        |
        | 32 random bytes converted to hexadecimal
        | = 64 hexadecimal characters.
        |--------------------------------------------------------------------------
        */

        if (
            !preg_match(
                '/\A[a-f0-9]{64}\z/D',
                $token
            )
        ) {
            $this->deleteRememberCookie();

            return;
        }

        /*
        |--------------------------------------------------------------------------
        | Hash Token
        |--------------------------------------------------------------------------
        */

        $tokenHash = hash(
            'sha256',
            $token
        );

        /*
        |--------------------------------------------------------------------------
        | Revoke Token
        |--------------------------------------------------------------------------
        */

        $this->loginModel->deleteRememberToken(
            $tokenHash
        );

        /*
        |--------------------------------------------------------------------------
        | Delete Browser Cookie
        |--------------------------------------------------------------------------
        */

        $this->deleteRememberCookie();
    }

    /*
    |--------------------------------------------------------------------------
    | Delete Remember-Me Cookie
    |--------------------------------------------------------------------------
    */

    private function deleteRememberCookie(): void
    {
        setcookie(
            self::REMEMBER_COOKIE,
            '',
            [
                'expires'  => time() - 3600,
                'path'     => '/',
                'domain'   => '',
                'secure'   => $this->isHttps(),
                'httponly' => true,
                'samesite' => 'Lax',
            ]
        );

        /*
        |--------------------------------------------------------------------------
        | Remove From Current Request
        |--------------------------------------------------------------------------
        */

        unset(
            $_COOKIE[self::REMEMBER_COOKIE]
        );
    }

    /*
    |--------------------------------------------------------------------------
    | Destroy Session
    |--------------------------------------------------------------------------
    */

    private function destroySession(): void
    {
        /*
        |--------------------------------------------------------------------------
        | Clear Session Data
        |--------------------------------------------------------------------------
        */

        $_SESSION = [];

        /*
        |--------------------------------------------------------------------------
        | Delete PHP Session Cookie
        |--------------------------------------------------------------------------
        */

        if (
            ini_get('session.use_cookies')
        ) {

            $params = session_get_cookie_params();

            setcookie(
                session_name(),
                '',
                [
                    'expires'  => time() - 42000,
                    'path'     => $params['path'] ?? '/',
                    'domain'   => $params['domain'] ?? '',
                    'secure'   => (bool) (
                        $params['secure'] ?? false
                    ),
                    'httponly' => (bool) (
                        $params['httponly'] ?? true
                    ),
                    'samesite' => $params['samesite'] ?? 'Lax',
                ]
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Destroy PHP Session
        |--------------------------------------------------------------------------
        */

        if (
            session_status() === PHP_SESSION_ACTIVE
        ) {

            if (!session_destroy()) {

                throw new RuntimeException(
                    'Unable to securely destroy session.'
                );
            }
        }

        /*
        |--------------------------------------------------------------------------
        | Start New Anonymous Session
        |--------------------------------------------------------------------------
        */

        if (
            session_start()
        ) {

            if (
                !session_regenerate_id(true)
            ) {

                throw new RuntimeException(
                    'Unable to establish new anonymous session.'
                );
            }

            /*
            |--------------------------------------------------------------------------
            | New CSRF Token
            |--------------------------------------------------------------------------
            */

            Csrf::regenerate();
        }
    }

    /*
    |--------------------------------------------------------------------------
    | HTTPS Detection
    |--------------------------------------------------------------------------
    */

    private function isHttps(): bool
    {
        return isset($_SERVER['HTTPS'])
            && strtolower(
                (string) $_SERVER['HTTPS']
            ) !== 'off';
    }

    /*
    |--------------------------------------------------------------------------
    | Redirect
    |--------------------------------------------------------------------------
    */

    private function redirect(
        string $path
    ): never {

        header(
            'Location: ' . App::url($path),
            true,
            303
        );

        exit;
    }
}