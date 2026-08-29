<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Config\App;
use RuntimeException;

final class DashboardController
{
    public function index(): void
    {
        /*
        |--------------------------------------------------------------------------
        | Authentication Check
        |--------------------------------------------------------------------------
        */

        if (
            !isset($_SESSION['authenticated']) ||
            $_SESSION['authenticated'] !== true
        ) {
            $this->redirect('/login');
        }

        /*
        |--------------------------------------------------------------------------
        | Validate Session UID
        |--------------------------------------------------------------------------
        */

        $uid = $_SESSION['uid'] ?? null;

        if (
            !is_int($uid) ||
            $uid <= 0
        ) {
            $this->destroyAuthenticationSession();

            $this->redirect('/login');
        }

        /*
        |--------------------------------------------------------------------------
        | Validate Authentication Timestamp
        |--------------------------------------------------------------------------
        */

        $authenticatedAt =
            $_SESSION['authenticated_at'] ?? null;

        if (
            !is_int($authenticatedAt) ||
            $authenticatedAt <= 0
        ) {
            $this->destroyAuthenticationSession();

            $this->redirect('/login');
        }

        /*
        |--------------------------------------------------------------------------
        | Determine Dashboard Page
        |--------------------------------------------------------------------------
        |
        | /dashboard
        |          -> overview
        |
        | /dashboard/profile
        |          -> profile
        |
        */

        $page = 'overview';

        $requestUri = (string) (
            $_SERVER['REQUEST_URI'] ?? ''
        );

        $requestPath = parse_url(
            $requestUri,
            PHP_URL_PATH
        );

        if (is_string($requestPath)) {

            $basePath = App::basePath();

            if (
                $basePath !== '' &&
                str_starts_with(
                    $requestPath,
                    $basePath
                )
            ) {
                $requestPath = substr(
                    $requestPath,
                    strlen($basePath)
                );
            }

            if (
                $requestPath === '/dashboard/profile'
            ) {
                $page = 'profile';
            }
        }

        /*
        |--------------------------------------------------------------------------
        | Dashboard Layout
        |--------------------------------------------------------------------------
        */

        $view = APP_PATH
            . DIRECTORY_SEPARATOR
            . 'Views'
            . DIRECTORY_SEPARATOR
            . 'Dashboard'
            . DIRECTORY_SEPARATOR
            . 'Index.php';

        if (!is_file($view)) {
            throw new RuntimeException(
                'Dashboard view unavailable.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Make Page Available To Index.php
        |--------------------------------------------------------------------------
        */

        require $view;
    }

    /*
    |--------------------------------------------------------------------------
    | Destroy Authentication Session
    |--------------------------------------------------------------------------
    */

    private function destroyAuthenticationSession(): void
    {
        $_SESSION = [];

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

        if (
            session_status() === PHP_SESSION_ACTIVE
        ) {
            session_destroy();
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