<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Config\App;
use App\Core\Security\Csrf;
use RuntimeException;

final class LogoutController
{
    /*
    |--------------------------------------------------------------------------
    | Logout
    |--------------------------------------------------------------------------
    |
    | Logout is intentionally POST-only.
    |
    | A GET request must never destroy an authenticated session.
    |
    */

    public function logout(): void
    {
        /*
        |--------------------------------------------------------------------------
        | Request Method
        |--------------------------------------------------------------------------
        */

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
        | CSRF Protection
        |--------------------------------------------------------------------------
        |
        | verifyRequest() reads:
        |
        |     $_POST['_csrf']
        |
        | and compares it against the session token.
        |
        */

        Csrf::verifyRequest();

        /*
        |--------------------------------------------------------------------------
        | Destroy Authentication Session
        |--------------------------------------------------------------------------
        */

        $this->destroySession();

        /*
        |--------------------------------------------------------------------------
        | Redirect To Login
        |--------------------------------------------------------------------------
        */

        $this->redirect('/login');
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
        | Clear All Session Variables
        |--------------------------------------------------------------------------
        */

        $_SESSION = [];

        /*
        |--------------------------------------------------------------------------
        | Delete Session Cookie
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
                    'Unable to securely destroy the session.'
                );
            }
        }

        /*
        |--------------------------------------------------------------------------
        | Start Fresh Anonymous Session
        |--------------------------------------------------------------------------
        |
        | This gives the browser a completely new session after logout.
        |
        */

        if (
            session_start()
        ) {
            if (!session_regenerate_id(true)) {
                throw new RuntimeException(
                    'Unable to establish a new anonymous session.'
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

