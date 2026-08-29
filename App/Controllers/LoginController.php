<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Config\App;
use App\Core\Security\Csrf;
use App\Models\LoginModel;
use RuntimeException;
use Throwable;

final class LoginController
{
    private LoginModel $loginModel;

    /*
    |--------------------------------------------------------------------------
    | Login Log
    |--------------------------------------------------------------------------
    */

    private const LOG_FILE =
        APP_PATH . DIRECTORY_SEPARATOR .
        'Logs' . DIRECTORY_SEPARATOR .
        'Login.log';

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
    | Login
    |--------------------------------------------------------------------------
    */

    public function login(): void
    {
        try {

            $method = strtoupper(
                (string) (
                    $_SERVER['REQUEST_METHOD'] ?? 'GET'
                )
            );

            /*
            |--------------------------------------------------------------------------
            | GET
            |--------------------------------------------------------------------------
            */

            if ($method === 'GET') {
                $this->showLoginForm();
                return;
            }

            /*
            |--------------------------------------------------------------------------
            | Only GET and POST Are Allowed
            |--------------------------------------------------------------------------
            */

            if ($method !== 'POST') {

                http_response_code(405);

                header('Allow: GET, POST');

                exit('Method Not Allowed');
            }

            /*
            |--------------------------------------------------------------------------
            | POST
            |--------------------------------------------------------------------------
            */

            $this->processLogin();

        } catch (Throwable $exception) {

            /*
            |--------------------------------------------------------------------------
            | Log Unexpected Login Error
            |--------------------------------------------------------------------------
            */

            $this->logError(
                'Unexpected login controller error.',
                $exception
            );

            /*
            |--------------------------------------------------------------------------
            | Do Not Expose Internal Error
            |--------------------------------------------------------------------------
            */

            $this->fail(
                'Unable to process your login request.'
            );
        }
    }

    /*
    |--------------------------------------------------------------------------
    | Display Login Form
    |--------------------------------------------------------------------------
    */

    private function showLoginForm(): void
    {
        /*
        |--------------------------------------------------------------------------
        | Ensure Session
        |--------------------------------------------------------------------------
        */

        $this->ensureSession();

        /*
        |--------------------------------------------------------------------------
        | Redirect Already Authenticated Users
        |--------------------------------------------------------------------------
        */

        if (
            isset($_SESSION['authenticated']) &&
            $_SESSION['authenticated'] === true
        ) {
            $this->redirect('/dashboard');
        }

        /*
        |--------------------------------------------------------------------------
        | Login View
        |--------------------------------------------------------------------------
        */

        $view = APP_PATH
            . DIRECTORY_SEPARATOR
            . 'Views'
            . DIRECTORY_SEPARATOR
            . 'Templates'
            . DIRECTORY_SEPARATOR
            . 'Login.php';

        if (!is_file($view)) {

            $this->logError(
                'Login view unavailable.'
            );

            throw new RuntimeException(
                'Login view unavailable.'
            );
        }

        require $view;
    }

    /*
    |--------------------------------------------------------------------------
    | Process Login
    |--------------------------------------------------------------------------
    */

    private function processLogin(): void
    {
        /*
        |--------------------------------------------------------------------------
        | Ensure Session
        |--------------------------------------------------------------------------
        */

        $this->ensureSession();

        /*
        |--------------------------------------------------------------------------
        | CSRF Protection
        |--------------------------------------------------------------------------
        |
        | IMPORTANT:
        |
        | Do not use:
        |
        |     Csrf::verify()
        |
        | without an argument.
        |
        | We explicitly retrieve the submitted token and validate it.
        |
        */

        $submittedCsrf = $_POST['_csrf'] ?? null;

        if (!is_string($submittedCsrf)) {

            $this->logError(
                'CSRF validation failed: token missing or invalid request type.'
            );

            $this->fail(
                'Invalid security token.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Validate CSRF Token
        |--------------------------------------------------------------------------
        */

        if (!Csrf::validate($submittedCsrf)) {

            /*
            |----------------------------------------------------------------------
            | IMPORTANT:
            | Never log the actual CSRF token.
            |---------------------------------------------------------------------- 
            */

            $storedTokenExists =
                isset($_SESSION['_csrf_token']) &&
                is_string($_SESSION['_csrf_token']);

            $storedTokenLength = $storedTokenExists
                ? strlen($_SESSION['_csrf_token'])
                : 0;

            $submittedTokenLength = strlen(
                $submittedCsrf
            );

            $this->logError(
                sprintf(
                    'CSRF validation failed. SESSION_ACTIVE=%s | STORED_TOKEN=%s | STORED_LENGTH=%d | SUBMITTED_LENGTH=%d',
                    session_status() === PHP_SESSION_ACTIVE
                        ? 'YES'
                        : 'NO',
                    $storedTokenExists
                        ? 'YES'
                        : 'NO',
                    $storedTokenLength,
                    $submittedTokenLength
                )
            );

            $this->fail(
                'Invalid security token.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Username / Email
        |--------------------------------------------------------------------------
        */

        $usernameOrEmail = trim(
            (string) (
                $_POST['usernameOrEmail'] ?? ''
            )
        );

        /*
        |--------------------------------------------------------------------------
        | Password
        |--------------------------------------------------------------------------
        */

        $password = (string) (
            $_POST['password'] ?? ''
        );

        /*
        |--------------------------------------------------------------------------
        | Validate Username / Email
        |--------------------------------------------------------------------------
        */

        if ($usernameOrEmail === '') {

            $this->logError(
                'Login failed: username/email was empty.'
            );

            $this->fail(
                'Username or email is required.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Username / Email Length
        |--------------------------------------------------------------------------
        */

        $usernameLength = function_exists('mb_strlen')
            ? mb_strlen(
                $usernameOrEmail,
                'UTF-8'
            )
            : strlen($usernameOrEmail);

        if ($usernameLength > 254) {

            $this->logError(
                'Login failed: username/email exceeded maximum length.'
            );

            $this->fail(
                'Invalid username/email or password.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Validate Password
        |--------------------------------------------------------------------------
        */

        if ($password === '') {

            $this->logError(
                'Login failed: password was empty.'
            );

            $this->fail(
                'Password is required.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Password Size Protection
        |--------------------------------------------------------------------------
        */

        if (strlen($password) > 4096) {

            $this->logError(
                'Login failed: password input exceeded maximum allowed size.'
            );

            $this->fail(
                'Invalid username/email or password.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Find User
        |--------------------------------------------------------------------------
        */

        $user = $this->loginModel
            ->findByUsernameOrEmail(
                $usernameOrEmail
            );

        /*
        |--------------------------------------------------------------------------
        | Generic Authentication Failure
        |--------------------------------------------------------------------------
        */

        if ($user === null) {

            $this->logError(
                'Login failed: user lookup returned no matching account.'
            );

            $this->fail(
                'Invalid username/email or password.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Password Hash
        |--------------------------------------------------------------------------
        */

        $passwordHash = $user['password'] ?? null;

        if (
            !is_string($passwordHash) ||
            $passwordHash === ''
        ) {

            $this->logError(
                'Login failed: account has no valid password hash.'
            );

            $this->fail(
                'Invalid username/email or password.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Verify Password
        |--------------------------------------------------------------------------
        */

        if (
            !password_verify(
                $password,
                $passwordHash
            )
        ) {

            $this->logError(
                'Login failed: password verification failed.'
            );

            $this->fail(
                'Invalid username/email or password.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Password Rehash
        |--------------------------------------------------------------------------
        */

        if (
            password_needs_rehash(
                $passwordHash,
                PASSWORD_ARGON2ID
            )
        ) {

            try {

                $newHash = password_hash(
                    $password,
                    PASSWORD_ARGON2ID
                );

                if (
                    is_string($newHash) &&
                    $newHash !== ''
                ) {

                    $this->loginModel->updatePasswordHash(
                        (int) (
                            $user['uid'] ?? 0
                        ),
                        $newHash
                    );
                }

            } catch (Throwable $exception) {

                /*
                |--------------------------------------------------------------------------
                | Rehash Failure
                |--------------------------------------------------------------------------
                |
                | Do not block an otherwise valid login.
                |
                */

                $this->logError(
                    'Password rehash failed.',
                    $exception
                );
            }
        }

        /*
        |--------------------------------------------------------------------------
        | Account Status
        |--------------------------------------------------------------------------
        */

        $status = strtolower(
            trim(
                (string) (
                    $user['status'] ?? ''
                )
            )
        );

        if ($status !== 'active') {

            $this->logError(
                'Login failed: account is not active.'
            );

            $this->fail(
                'Your account is not available for login.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | User UID
        |--------------------------------------------------------------------------
        */

        $uid = (int) (
            $user['uid'] ?? 0
        );

        if ($uid <= 0) {

            $this->logError(
                'Login failed: authenticated user has an invalid UID.'
            );

            throw new RuntimeException(
                'Authenticated user has no valid UID.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Role Type UID
        |--------------------------------------------------------------------------
        */

        $roleTypeUid = (int) (
            $user['role_type_uid'] ?? 0
        );

        if ($roleTypeUid <= 0) {

            $this->logError(
                'Login failed: user has an invalid role type UID.'
            );

            throw new RuntimeException(
                'Authenticated user has no valid role type.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Role Type Name
        |--------------------------------------------------------------------------
        */

        $roleTypeName = trim(
            (string) (
                $user['role_type_name'] ?? ''
            )
        );

        /*
        |--------------------------------------------------------------------------
        | Role Type Category
        |--------------------------------------------------------------------------
        */

        $roleTypeCategory = strtolower(
            trim(
                (string) (
                    $user['role_type_category'] ?? ''
                )
            )
        );

        if (
            $roleTypeName === '' ||
            $roleTypeCategory === ''
        ) {

            $this->logError(
                'Login failed: role type information is incomplete.'
            );

            throw new RuntimeException(
                'Authenticated user has no valid role type.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Role Type Status
        |--------------------------------------------------------------------------
        */

        $roleTypeStatus = strtolower(
            trim(
                (string) (
                    $user['role_type_status'] ?? ''
                )
            )
        );

        if ($roleTypeStatus !== 'active') {

            $this->logError(
                'Login failed: associated role type is not active.'
            );

            $this->fail(
                'Your organization is not available for login.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Allowed Role Categories
        |--------------------------------------------------------------------------
        */

        $allowedCategories = [
            'school',
            'office',
            'company',
            'organization',
            'other',
        ];

        if (
            !in_array(
                $roleTypeCategory,
                $allowedCategories,
                true
            )
        ) {

            $this->logError(
                'Login failed: invalid role type category.'
            );

            throw new RuntimeException(
                'Authenticated user has an invalid role category.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Session ID Regeneration
        |--------------------------------------------------------------------------
        */

        if (!session_regenerate_id(true)) {

            $this->logError(
                'Login failed: session ID regeneration failed.'
            );

            throw new RuntimeException(
                'Unable to establish a secure session.'
            );
        }

        /*
        |--------------------------------------------------------------------------
        | Regenerate CSRF Token
        |--------------------------------------------------------------------------
        */

        Csrf::regenerate();

        /*
        |--------------------------------------------------------------------------
        | Clear Previous Login Error
        |--------------------------------------------------------------------------
        */

        unset(
            $_SESSION['login_error']
        );

        /*
        |--------------------------------------------------------------------------
        | Authentication Session
        |--------------------------------------------------------------------------
        */

        $_SESSION['authenticated'] = true;

        $_SESSION['uid'] = $uid;

        $_SESSION['username'] = (string) (
            $user['username'] ?? ''
        );

        $_SESSION['role_type_uid'] = $roleTypeUid;

        $_SESSION['role_type_name'] = $roleTypeName;

        $_SESSION['role_type_category'] =
            $roleTypeCategory;

        $_SESSION['authenticated_at'] = time();

        /*
        |--------------------------------------------------------------------------
        | Successful Login Log
        |--------------------------------------------------------------------------
        |
        | Username/email/password are intentionally NOT logged.
        |
        */

        $this->logError(
            sprintf(
                'Login successful. UID=%d | ROLE_TYPE_UID=%d | ROLE_CATEGORY=%s',
                $uid,
                $roleTypeUid,
                $roleTypeCategory
            )
        );

        /*
        |--------------------------------------------------------------------------
        | Redirect To Dashboard
        |--------------------------------------------------------------------------
        */

        $this->redirect(
            '/dashboard'
        );
    }

    /*
    |--------------------------------------------------------------------------
    | Ensure Session
    |--------------------------------------------------------------------------
    */

    private function ensureSession(): void
    {
        if (
            session_status() !== PHP_SESSION_ACTIVE
        ) {
            throw new RuntimeException(
                'Login requires an active session.'
            );
        }
    }

    /*
    |--------------------------------------------------------------------------
    | Authentication Failure
    |--------------------------------------------------------------------------
    */

    private function fail(
        string $message
    ): never {

        $this->ensureSession();

        $_SESSION['login_error'] = $message;

        $this->redirect(
            '/login'
        );
    }

    /*
    |--------------------------------------------------------------------------
    | Application Redirect
    |--------------------------------------------------------------------------
    */

    private function redirect(
        string $path
    ): never {

        $url = App::url(
            $path
        );

        header(
            'Location: ' . $url,
            true,
            303
        );

        exit;
    }

    /*
    |--------------------------------------------------------------------------
    | Login Error Logger
    |--------------------------------------------------------------------------
    */

    private function logError(
        string $message,
        ?Throwable $exception = null
    ): void {

        $directory = dirname(
            self::LOG_FILE
        );

        /*
        |--------------------------------------------------------------------------
        | Create Log Directory
        |--------------------------------------------------------------------------
        */

        if (!is_dir($directory)) {

            if (
                !mkdir(
                    $directory,
                    0750,
                    true
                ) &&
                !is_dir($directory)
            ) {

                error_log(
                    '[DocTracker] Unable to create login log directory.'
                );

                return;
            }
        }

        /*
        |--------------------------------------------------------------------------
        | Timestamp
        |--------------------------------------------------------------------------
        */

        $timestamp = date(
            'Y-m-d H:i:s'
        );

        /*
        |--------------------------------------------------------------------------
        | Request Method
        |--------------------------------------------------------------------------
        */

        $requestMethod =
            $_SERVER['REQUEST_METHOD'] ?? 'UNKNOWN';

        /*
        |--------------------------------------------------------------------------
        | Request URI
        |--------------------------------------------------------------------------
        */

        $requestUri =
            $_SERVER['REQUEST_URI'] ?? 'UNKNOWN';

        $requestUri = strtok(
            $requestUri,
            '?'
        );

        if ($requestUri === false) {
            $requestUri = 'UNKNOWN';
        }

        /*
        |--------------------------------------------------------------------------
        | IP Address
        |--------------------------------------------------------------------------
        */

        $ipAddress =
            $_SERVER['REMOTE_ADDR'] ?? '';

        if (
            filter_var(
                $ipAddress,
                FILTER_VALIDATE_IP
            ) === false
        ) {
            $ipAddress = 'UNKNOWN';
        }

        /*
        |--------------------------------------------------------------------------
        | Session Status
        |--------------------------------------------------------------------------
        */

        $sessionStatus =
            session_status() === PHP_SESSION_ACTIVE
                ? 'ACTIVE'
                : 'INACTIVE';

        /*
        |--------------------------------------------------------------------------
        | Build Log Message
        |--------------------------------------------------------------------------
        */

        $logMessage = sprintf(
            '[%s] %s | METHOD=%s | URI=%s | IP=%s | SESSION=%s',
            $timestamp,
            $message,
            $requestMethod,
            $requestUri,
            $ipAddress,
            $sessionStatus
        );

        /*
        |--------------------------------------------------------------------------
        | Exception Information
        |--------------------------------------------------------------------------
        */

        if ($exception !== null) {

            $logMessage .= sprintf(
                ' | EXCEPTION=%s | FILE=%s | LINE=%d',
                $exception->getMessage(),
                $exception->getFile(),
                $exception->getLine()
            );
        }

        $logMessage .= PHP_EOL;

        /*
        |--------------------------------------------------------------------------
        | Write Log
        |--------------------------------------------------------------------------
        */

        if (
            file_put_contents(
                self::LOG_FILE,
                $logMessage,
                FILE_APPEND | LOCK_EX
            ) === false
        ) {

            error_log(
                '[DocTracker] Unable to write Login.log.'
            );
        }
    }
}

