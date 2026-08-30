<?php

declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| Paths
|--------------------------------------------------------------------------
*/

define('BASE_PATH', __DIR__);
define('APP_PATH', BASE_PATH . DIRECTORY_SEPARATOR . 'App');
define('STORAGE_PATH', BASE_PATH . DIRECTORY_SEPARATOR . 'Storage');
define('PUBLIC_PATH', APP_PATH . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'Public');

/*
|--------------------------------------------------------------------------
| Autoloader
|--------------------------------------------------------------------------
*/

spl_autoload_register(
    static function (string $class): void {

        $prefix = 'App\\';

        if (
            strncmp(
                $class,
                $prefix,
                strlen($prefix)
            ) !== 0
        ) {
            return;
        }

        $relativeClass = substr(
            $class,
            strlen($prefix)
        );

        if (
            $relativeClass === false ||
            $relativeClass === ''
        ) {
            return;
        }

        if (
            str_contains($relativeClass, '..') ||
            str_contains($relativeClass, "\0")
        ) {
            return;
        }

        $file = APP_PATH
            . DIRECTORY_SEPARATOR
            . str_replace(
                '\\',
                DIRECTORY_SEPARATOR,
                $relativeClass
            )
            . '.php';

        if (is_file($file)) {
            require_once $file;
        }
    }
);

/*
|--------------------------------------------------------------------------
| Environment
|--------------------------------------------------------------------------
*/

\App\Core\Env::load(
    BASE_PATH . DIRECTORY_SEPARATOR . '.env'
);

/*
|--------------------------------------------------------------------------
| Error Handling
|--------------------------------------------------------------------------
*/

$development = \App\Core\Env::boolean(
    'APP_DEBUG',
    false
);

ini_set(
    'display_errors',
    $development ? '1' : '0'
);

ini_set(
    'display_startup_errors',
    $development ? '1' : '0'
);

ini_set(
    'log_errors',
    '1'
);

error_reporting(E_ALL);

/*
|--------------------------------------------------------------------------
| PHP Information
|--------------------------------------------------------------------------
*/

ini_set(
    'expose_php',
    '0'
);

if (function_exists('header_remove')) {
    header_remove('X-Powered-By');
}

/*
|--------------------------------------------------------------------------
| HTTPS
|--------------------------------------------------------------------------
*/

$isHttps =
    isset($_SERVER['HTTPS']) &&
    strtolower(
        (string) $_SERVER['HTTPS']
    ) !== 'off';

/*
|--------------------------------------------------------------------------
| Session Security
|--------------------------------------------------------------------------
*/

ini_set(
    'session.use_strict_mode',
    '1'
);

ini_set(
    'session.use_only_cookies',
    '1'
);

ini_set(
    'session.use_trans_sid',
    '0'
);

ini_set(
    'session.use_cookies',
    '1'
);

session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'domain'   => '',
    'secure'   => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax',
]);

if (
    session_status() !== PHP_SESSION_ACTIVE
) {
    session_start();
}


/*
|--------------------------------------------------------------------------
| Automatic Remember-Me Authentication
|--------------------------------------------------------------------------
*/

try {

    if (
        !isset($_SESSION['authenticated']) ||
        $_SESSION['authenticated'] !== true
    ) {
        \App\Core\Security\RememberMe::authenticate();
    }

} catch (Throwable $exception) {

    error_log(
        sprintf(
            '[DocTracker] Remember-me authentication error: %s in %s:%d',
            $exception->getMessage(),
            $exception->getFile(),
            $exception->getLine()
        )
    );
}

/*
|--------------------------------------------------------------------------
| Security Headers
|--------------------------------------------------------------------------
*/

header(
    'X-Content-Type-Options: nosniff'
);

header(
    'X-Frame-Options: SAMEORIGIN'
);

header(
    'Referrer-Policy: strict-origin-when-cross-origin'
);

header(
    'Permissions-Policy: ' .
    'camera=(), ' .
    'microphone=(), ' .
    'geolocation=(), ' .
    'payment=(), ' .
    'usb=()'
);

header(
    "Content-Security-Policy: " .
    "default-src 'self'; " .
    "base-uri 'self'; " .
    "form-action 'self'; " .
    "frame-ancestors 'self'; " .
    "object-src 'none'; " .
    "script-src 'self'; " .
    "style-src 'self'; " .
    "img-src 'self' data:; " .
    "font-src 'self'; " .
    "connect-src 'self'"
);

if ($isHttps) {
    header(
        'Strict-Transport-Security: ' .
        'max-age=31536000; includeSubDomains'
    );
}

/*
|--------------------------------------------------------------------------
| Request Path
|--------------------------------------------------------------------------
*/

$requestUri = (string) (
    $_SERVER['REQUEST_URI'] ?? '/'
);

$requestPath = parse_url(
    $requestUri,
    PHP_URL_PATH
);

if (!is_string($requestPath)) {
    $requestPath = '/';
}

/*
|--------------------------------------------------------------------------
| Remove Application Base Path
|--------------------------------------------------------------------------
|
| /doctracker/login
|          ↓
| /login
|
| /doctracker/dashboard
|          ↓
| /dashboard
|
|--------------------------------------------------------------------------
*/

$basePath = \App\Config\App::basePath();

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
    $requestPath === '' ||
    $requestPath === false
) {
    $requestPath = '/';
}

/*
|--------------------------------------------------------------------------
| Normalize Trailing Slash
|--------------------------------------------------------------------------
*/

if (
    $requestPath !== '/' &&
    str_ends_with(
        $requestPath,
        '/'
    )
) {
    $requestPath = rtrim(
        $requestPath,
        '/'
    );
}

/*
|--------------------------------------------------------------------------
| Router
|--------------------------------------------------------------------------
*/

try {

    switch ($requestPath) {

        /*
        |--------------------------------------------------------------------------
        | Login
        |--------------------------------------------------------------------------
        */

        case '/login':

            $controller =
                new \App\Controllers\LoginController();

            $controller->login();

            break;

        case '/logout':

            $controller =
                new \App\Controllers\LogoutController();

            $controller->logout();

            break;

        /*
        |--------------------------------------------------------------------------
        | Dashboard
        |--------------------------------------------------------------------------
        */

        case '/dashboard':

            $controller =
                new \App\Controllers\DashboardController();

            $controller->index();

            break;

        case '/dashboard/profile':

            $controller =
                new \App\Controllers\DashboardController();

            $controller->index();

            break;

        /*
        |--------------------------------------------------------------------------
        | Root
        |--------------------------------------------------------------------------
        */

        case '/':

            header(
                'Location: ' .
                \App\Config\App::url('/login'),
                true,
                303
            );

            exit;

        /*
        |--------------------------------------------------------------------------
        | Not Found
        |--------------------------------------------------------------------------
        */

        default:

            http_response_code(404);

            echo 'Page Not Found.';

            break;
    }

} catch (Throwable $exception) {

    http_response_code(500);

    error_log(
        sprintf(
            '[DocTracker] %s in %s:%d',
            $exception->getMessage(),
            $exception->getFile(),
            $exception->getLine()
        )
    );

    if ($development) {

        echo '<pre>';

        echo htmlspecialchars(
            $exception->getMessage(),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );

        echo '</pre>';

    } else {

        echo 'Application error.';
    }
}