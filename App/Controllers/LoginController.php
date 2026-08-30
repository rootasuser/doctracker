<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Config\App;
use App\Core\Logging\LoginActivityLogger;
use App\Core\Security\Csrf;
use App\Models\LoginModel;
use RuntimeException;
use Throwable;

/**
 * Handles user authentication (login form + login processing).
 */
final class LoginController
{
    private const MAX_IDENTIFIER_LENGTH = 254;
    private const MAX_PASSWORD_LENGTH   = 4096;
    private const REMEMBER_ME_TTL       = 30 * 24 * 60 * 60; // 30 days

    private const ALLOWED_ROLE_CATEGORIES = [
        'school',
        'office',
        'company',
        'organization',
        'other',
    ];

    private LoginModel $loginModel;

    public function __construct()
    {
        $this->loginModel = new LoginModel();
    }

    /**
     * Entry point: dispatches GET (show form) / POST (process login).
     */
    public function login(): void
    {
        try {
            $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

            if ($method === 'GET') {
                $this->showLoginForm();
                return;
            }

            if ($method !== 'POST') {
                http_response_code(405);
                header('Allow: GET, POST');
                exit('Method Not Allowed');
            }

            $this->processLogin();
        } catch (Throwable $exception) {
            // Avoiding to leak internals to the client.
            LoginActivityLogger::log('Unexpected login controller error.', $exception);
            $this->fail('Unable to process your login request.');
        }
    }

    private function showLoginForm(): void
    {
        $this->ensureSession();

        if (($_SESSION['authenticated'] ?? false) === true) {
            $this->redirect('/dashboard');
        }

        $view = APP_PATH . DIRECTORY_SEPARATOR . 'Views' . DIRECTORY_SEPARATOR
            . 'Templates' . DIRECTORY_SEPARATOR . 'Login.php';

        if (!is_file($view)) {
            LoginActivityLogger::log('Login view unavailable.');
            throw new RuntimeException('Login view unavailable.');
        }

        require $view;
    }

    private function processLogin(): void
    {
        $this->ensureSession();

        $this->validateCsrf();

        $usernameOrEmail = $this->requiredPostString(
            'usernameOrEmail',
            'Username or email is required.',
            'Login failed: username/email was empty.'
        );

        $this->assertMaxLength(
            $usernameOrEmail,
            self::MAX_IDENTIFIER_LENGTH,
            'Login failed: username/email exceeded maximum length.'
        );

        $password = $this->requiredPostString(
            'password',
            'Password is required.',
            'Login failed: password was empty.',
            trimValue: false
        );

        if (strlen($password) > self::MAX_PASSWORD_LENGTH) {
            $this->fail('Invalid username/email or password.', 'Login failed: password input exceeded maximum allowed size.');
        }

        $user = $this->loginModel->findByUsernameOrEmail($usernameOrEmail);

        if ($user === null) {
            $this->fail('Invalid username/email or password.', 'Login failed: user lookup returned no matching account.');
        }

        $passwordHash = $user['password'] ?? null;

        if (!is_string($passwordHash) || $passwordHash === '') {
            $this->fail('Invalid username/email or password.', 'Login failed: account has no valid password hash.');
        }

        if (!password_verify($password, $passwordHash)) {
            $this->fail('Invalid username/email or password.', 'Login failed: password verification failed.');
        }

        $this->rehashPasswordIfNeeded($user, $passwordHash, $password);

        $status = $this->normalize($user['status'] ?? '');

        if ($status !== 'active') {
            $this->fail('Your account is not available for login.', 'Login failed: account is not active.');
        }

        $uid = (int) ($user['uid'] ?? 0);

        if ($uid <= 0) {
            LoginActivityLogger::log('Login failed: authenticated user has an invalid UID.');
            throw new RuntimeException('Authenticated user has no valid UID.');
        }

        [$roleTypeUid, $roleTypeName, $roleTypeCategory] = $this->resolveRole($user);

        // Regenerating the session ID before establishing an authenticated session
        // to prevent session fixation.
        if (!session_regenerate_id(true)) {
            LoginActivityLogger::log('Login failed: session ID regeneration failed.');
            throw new RuntimeException('Unable to establish a secure session.');
        }

        if (($_POST['remember_me'] ?? null) === '1') {
            $this->issueRememberMeToken($uid);
        }

        Csrf::regenerate();

        unset($_SESSION['login_error']);

        $_SESSION['authenticated']       = true;
        $_SESSION['uid']                 = $uid;
        $_SESSION['username']            = (string) ($user['username'] ?? '');
        $_SESSION['role_type_uid']       = $roleTypeUid;
        $_SESSION['role_type_name']      = $roleTypeName;
        $_SESSION['role_type_category']  = $roleTypeCategory;
        $_SESSION['authenticated_at']    = time();

        // Username/email/password are intentionally NOT logged.
        LoginActivityLogger::log(sprintf(
            'Login successful. UID=%d | ROLE_TYPE_UID=%d | ROLE_CATEGORY=%s',
            $uid,
            $roleTypeUid,
            $roleTypeCategory
        ));

        $this->redirect('/dashboard');
    }

    /**
     * Validates the CSRF token submitted with the login form.
     */
    private function validateCsrf(): void
    {
        $submittedCsrf = $_POST['_csrf'] ?? null;

        if (!is_string($submittedCsrf)) {
            $this->fail('Invalid security token.', 'CSRF validation failed: token missing or invalid request type.');
        }

        if (!Csrf::validate($submittedCsrf)) {
            // Avoiding to log the actual CSRF token — only diagnostic metadata.
            $storedTokenExists = isset($_SESSION['_csrf_token']) && is_string($_SESSION['_csrf_token']);
            $storedTokenLength = $storedTokenExists ? strlen($_SESSION['_csrf_token']) : 0;

            $this->fail(
                'Invalid security token.',
                sprintf(
                    'CSRF validation failed. SESSION_ACTIVE=%s | STORED_TOKEN=%s | STORED_LENGTH=%d | SUBMITTED_LENGTH=%d',
                    session_status() === PHP_SESSION_ACTIVE ? 'YES' : 'NO',
                    $storedTokenExists ? 'YES' : 'NO',
                    $storedTokenLength,
                    strlen($submittedCsrf)
                )
            );
        }
    }

    /**
     * Rehashes the user's password if the current hash uses outdated parameters.
     * Failure to rehash must never block an otherwise valid login.
     */
    private function rehashPasswordIfNeeded(array $user, string $passwordHash, string $password): void
    {
        if (!password_needs_rehash($passwordHash, PASSWORD_ARGON2ID)) {
            return;
        }

        try {
            $newHash = password_hash($password, PASSWORD_ARGON2ID);

            if (is_string($newHash) && $newHash !== '') {
                $this->loginModel->updatePasswordHash((int) ($user['uid'] ?? 0), $newHash);
            }
        } catch (Throwable $exception) {
            LoginActivityLogger::log('Password rehash failed.', $exception);
        }
    }

    /**
     * Validates and returns the user's role information.
     *
     * @return array{0:int,1:string,2:string} [roleTypeUid, roleTypeName, roleTypeCategory]
     */
    private function resolveRole(array $user): array
    {
        $roleTypeUid = (int) ($user['role_type_uid'] ?? 0);

        if ($roleTypeUid <= 0) {
            LoginActivityLogger::log('Login failed: user has an invalid role type UID.');
            throw new RuntimeException('Authenticated user has no valid role type.');
        }

        $roleTypeName     = trim((string) ($user['role_type_name'] ?? ''));
        $roleTypeCategory = $this->normalize($user['role_type_category'] ?? '');

        if ($roleTypeName === '' || $roleTypeCategory === '') {
            LoginActivityLogger::log('Login failed: role type information is incomplete.');
            throw new RuntimeException('Authenticated user has no valid role type.');
        }

        $roleTypeStatus = $this->normalize($user['role_type_status'] ?? '');

        if ($roleTypeStatus !== 'active') {
            $this->fail('Your organization is not available for login.', 'Login failed: associated role type is not active.');
        }

        if (!in_array($roleTypeCategory, self::ALLOWED_ROLE_CATEGORIES, true)) {
            LoginActivityLogger::log('Login failed: invalid role type category.');
            throw new RuntimeException('Authenticated user has an invalid role category.');
        }

        return [$roleTypeUid, $roleTypeName, $roleTypeCategory];
    }

    /**
     * Issues a "remember me" persistent-login cookie.
     *
     * Previous tokens for the account are cleared first so that at most one
     * remember-me credential is valid per account at a time.
     */
    private function issueRememberMeToken(int $uid): void
    {
        $rememberToken     = bin2hex(random_bytes(32));
        $rememberTokenHash = hash('sha256', $rememberToken); // only the hash is persisted
        $expiresAt         = date('Y-m-d H:i:s', time() + self::REMEMBER_ME_TTL);

        // Atomic delete-old/insert-new: avoids a window where a concurrent
        // request could see zero or two live tokens for this account.
        $this->loginModel->replaceRememberToken($uid, $rememberTokenHash, $expiresAt);

        setcookie('dt_remember', $rememberToken, [
            'expires'  => time() + self::REMEMBER_ME_TTL,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $this->isHttps(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    private function ensureSession(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new RuntimeException('Login requires an active session.');
        }
    }

    private function isHttps(): bool
    {
        return isset($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off';
    }

    /**
     * Reads a required POST field, failing (with redirect) if it's missing/empty.
     */
    private function requiredPostString(
        string $key,
        string $userMessage,
        string $logMessage,
        bool $trimValue = true
    ): string {
        $value = (string) ($_POST[$key] ?? '');

        if ($trimValue) {
            $value = trim($value);
        }

        if ($value === '') {
            $this->fail($userMessage, $logMessage);
        }

        return $value;
    }

    private function assertMaxLength(string $value, int $maxLength, string $logMessage): void
    {
        $length = function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);

        if ($length > $maxLength) {
            $this->fail('Invalid username/email or password.', $logMessage);
        }
    }

    private function normalize(mixed $value): string
    {
        return strtolower(trim((string) $value));
    }

    /**
     * Logs the failure reason, stores a generic user-facing message in the
     * session, and redirects back to the login page. Never returns.
     */
    private function fail(string $userMessage, ?string $logMessage = null): never
    {
        if ($logMessage !== null) {
            LoginActivityLogger::log($logMessage);
        }

        $this->ensureSession();

        $_SESSION['login_error'] = $userMessage;

        $this->redirect('/login');
    }

    private function redirect(string $path): never
    {
        header('Location: ' . App::url($path), true, 303);
        exit;
    }

}