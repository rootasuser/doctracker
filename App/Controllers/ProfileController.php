<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Config\App;
use App\Core\Env;
use App\Core\Security\Csrf;
use App\Models\ProfileModel;
use RuntimeException;
use Throwable;

final class ProfileController
{
    private const MIN_USERNAME_LENGTH = 3;
    private const MAX_USERNAME_LENGTH = 100;
    private const MAX_EMAIL_LENGTH    = 254;
    private const MAX_NAME_LENGTH     = 255;
    private const MIN_PASSWORD_LENGTH = 12;
    private const MAX_PASSWORD_LENGTH = 4096;

    private ProfileModel $profileModel;

    public function __construct()
    {
        $this->profileModel = new ProfileModel();
    }

    public function index(): void
    {
        try {
            $this->ensureAuthenticated();

            $uid = $this->getAuthenticatedUid();

            $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

            if ($method === 'POST') {
                $this->update($uid);
                return;
            }

            if ($method !== 'GET') {
                http_response_code(405);
                header('Allow: GET, POST');
                exit('Method Not Allowed');
            }

            $this->renderProfile($uid);
        } catch (Throwable $exception) {
            $this->handleUnexpectedError($exception);
        }
    }

    private function renderProfile(int $uid): void
    {
        $user = $this->profileModel->findByUid($uid);

        if ($user === null) {
            $this->destroyAuthenticationSession();
            $this->redirect('/login');
        }

        $page = 'profile';

        $username   = $this->escape($user['username'] ?? '');
        $email      = $this->escape($user['email'] ?? '');
        $firstname  = $this->escape($user['firstname'] ?? '');
        $lastname   = $this->escape($user['lastname'] ?? '');
        $officeType = $this->escape($user['office_type'] ?? '');

        $view = APP_PATH . DIRECTORY_SEPARATOR . 'Views' . DIRECTORY_SEPARATOR
            . 'Dashboard' . DIRECTORY_SEPARATOR . 'Index.php';

        if (!is_file($view)) {
            throw new RuntimeException('Dashboard view unavailable.');
        }

        require $view;
    }

    private function update(int $uid): never
    {
        $this->validateCsrf();

        $username   = $this->postString('username');
        $email      = $this->postString('email');
        $firstname  = $this->postString('firstname');
        $lastname   = $this->postString('lastname');
        $officeType = $this->postString('office_type');

        $currentPassword = (string) ($_POST['current_password'] ?? '');
        $newPassword     = (string) ($_POST['new_password'] ?? '');
        $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

        $this->validateProfileFields($username, $email, $firstname, $lastname, $officeType, $uid);

        $passwordHash = $this->resolvePasswordChange(
            $uid,
            $currentPassword,
            $newPassword,
            $confirmPassword
        );

        $this->persistUpdate($uid, $username, $email, $firstname, $lastname, $officeType, $passwordHash);

        // Regenerate the session ID after any profile change, particularly
        // important when password or email changes.
        if (!session_regenerate_id(true)) {
            throw new RuntimeException('Unable to regenerate secure session.');
        }

        $_SESSION['username'] = $username;

        Csrf::regenerate();

        $_SESSION['profile_success'] = 'Your profile has been updated successfully.';

        $this->redirect('/dashboard/profile');
    }

    private function validateCsrf(): void
    {
        $submittedCsrf = $_POST['_csrf'] ?? null;

        if (!is_string($submittedCsrf) || !Csrf::validate($submittedCsrf)) {
            $this->profileFail('Invalid security token.');
        }
    }

    private function validateProfileFields(
        string $username,
        string $email,
        string $firstname,
        string $lastname,
        string $officeType,
        int $uid
    ): void {
        if ($username === '') {
            $this->profileFail('Username is required.');
        }

        if (strlen($username) < self::MIN_USERNAME_LENGTH || strlen($username) > self::MAX_USERNAME_LENGTH) {
            $this->profileFail(sprintf(
                'Username must be between %d and %d characters.',
                self::MIN_USERNAME_LENGTH,
                self::MAX_USERNAME_LENGTH
            ));
        }

        if (!preg_match('/^[A-Za-z0-9._-]+$/', $username)) {
            $this->profileFail('Username contains invalid characters.');
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $this->profileFail('Please enter a valid email address.');
        }

        if (strlen($email) > self::MAX_EMAIL_LENGTH) {
            $this->profileFail('Email address is too long.');
        }

        if (strlen($firstname) > self::MAX_NAME_LENGTH) {
            $this->profileFail('First name is too long.');
        }

        if (strlen($lastname) > self::MAX_NAME_LENGTH) {
            $this->profileFail('Last name is too long.');
        }

        if (strlen($officeType) > self::MAX_NAME_LENGTH) {
            $this->profileFail('Office type is too long.');
        }

        if ($this->profileModel->usernameExists($username, $uid)) {
            $this->profileFail('Username is already in use.');
        }

        if ($this->profileModel->emailExists($email, $uid)) {
            $this->profileFail('Email address is already in use.');
        }
    }

    /**
     * Validates a requested password change and returns the new hash, or
     * null if the user isn't changing their password.
     */
    private function resolvePasswordChange(
        int $uid,
        string $currentPassword,
        string $newPassword,
        string $confirmPassword
    ): ?string {
        $changingPassword = $newPassword !== '' || $confirmPassword !== '';

        if (!$changingPassword) {
            return null;
        }

        if ($currentPassword === '') {
            $this->profileFail('Current password is required to change your password.');
        }

        if (!$this->profileModel->verifyPassword($uid, $currentPassword)) {
            $this->profileFail('Current password is incorrect.');
        }

        if (strlen($newPassword) < self::MIN_PASSWORD_LENGTH) {
            $this->profileFail(sprintf(
                'New password must contain at least %d characters.',
                self::MIN_PASSWORD_LENGTH
            ));
        }

        if (strlen($newPassword) > self::MAX_PASSWORD_LENGTH) {
            $this->profileFail('New password is too long.');
        }

        if (!hash_equals($newPassword, $confirmPassword)) {
            $this->profileFail('New passwords do not match.');
        }

        $passwordHash = password_hash($newPassword, PASSWORD_ARGON2ID);

        if (!is_string($passwordHash) || $passwordHash === '') {
            throw new RuntimeException('Unable to securely hash password.');
        }

        return $passwordHash;
    }

    private function persistUpdate(
        int $uid,
        string $username,
        string $email,
        string $firstname,
        string $lastname,
        string $officeType,
        ?string $passwordHash
    ): void {
        // The transaction lives inside ProfileModel, since db() is
        // protected on BaseModel and only model classes may call it.
        $this->profileModel->updateProfileAndPassword(
            $uid,
            $username,
            $email,
            $firstname,
            $lastname,
            $officeType,
            $passwordHash
        );
    }

    private function ensureAuthenticated(): void
    {
        if (($_SESSION['authenticated'] ?? false) !== true) {
            $this->redirect('/login');
        }
    }

    private function getAuthenticatedUid(): int
    {
        $uid = $_SESSION['uid'] ?? null;

        if (!is_int($uid) || $uid <= 0) {
            $this->destroyAuthenticationSession();
            $this->redirect('/login');
        }

        return $uid;
    }

    private function postString(string $key): string
    {
        return trim((string) ($_POST[$key] ?? ''));
    }

    private function escape(mixed $value): string
    {
        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    private function profileFail(string $message): never
    {
        $_SESSION['profile_error'] = $message;

        $this->redirect('/dashboard/profile');
    }

    /**
     * Clears server-side session data AND the session cookie. Matches
     * DashboardController's implementation — without clearing the cookie,
     * the browser keeps sending a session ID for data that no longer
     * exists server-side.
     */
    private function destroyAuthenticationSession(): void
    {
        $_SESSION = [];

        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();

            setcookie(session_name(), '', [
                'expires'  => time() - 42000,
                'path'     => $params['path'] ?? '/',
                'domain'   => $params['domain'] ?? '',
                'secure'   => (bool) ($params['secure'] ?? false),
                'httponly' => (bool) ($params['httponly'] ?? true),
                'samesite' => $params['samesite'] ?? 'Lax',
            ]);
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    /**
     * Logs the exception and shows either the real message (APP_DEBUG=true)
     * or a generic message (production), matching the bootstrap's behavior
     * for the same flag — previously this always showed the generic
     * message regardless of APP_DEBUG.
     */
    private function handleUnexpectedError(Throwable $exception): void
    {
        error_log(sprintf(
            '[DocTracker] Profile error: %s in %s:%d',
            $exception->getMessage(),
            $exception->getFile(),
            $exception->getLine()
        ));

        http_response_code(500);

        if (Env::boolean('APP_DEBUG', false)) {
            echo '<pre>' . $this->escape($exception->getMessage()) . '</pre>';
        } else {
            echo 'Application error.';
        }
    }

    private function redirect(string $path): never
    {
        header('Location: ' . App::url($path), true, 303);
        exit;
    }
}