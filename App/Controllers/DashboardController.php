<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Config\App;
use App\Core\Logging\LoginActivityLogger;
use App\Models\LoginModel;
use RuntimeException;

final class DashboardController
{
    // Session is force-expired after this long with no activity.
    private const IDLE_TIMEOUT_SECONDS = 1800; // 30 minutes

    // Session is force-expired this long after login, regardless of activity.
    private const ABSOLUTE_TIMEOUT_SECONDS = 43200; // 12 hours

    // How often account/role status is re-checked against the database.
    // Keeps a disabled account or suspended role from staying usable for the
    // life of the session, without hitting the database on every request.
    private const STATUS_RECHECK_INTERVAL_SECONDS = 300; // 5 minutes

    private LoginModel $loginModel;

    public function __construct()
    {
        $this->loginModel = new LoginModel();
    }

    public function index(): void
    {
        if (($_SESSION['authenticated'] ?? false) !== true) {
            $this->redirect('/login');
        }

        $uid = $_SESSION['uid'] ?? null;

        if (!is_int($uid) || $uid <= 0) {
            $this->expireSession('Dashboard access denied: invalid session UID.');
        }

        $authenticatedAt = $_SESSION['authenticated_at'] ?? null;

        if (!is_int($authenticatedAt) || $authenticatedAt <= 0) {
            $this->expireSession('Dashboard access denied: invalid authentication timestamp.');
        }

        $this->enforceSessionTimeouts($authenticatedAt);
        $this->revalidateAccountStatus($uid);

        $_SESSION['last_activity'] = time();

        $page = $this->resolvePage();

        $view = APP_PATH . DIRECTORY_SEPARATOR . 'Views' . DIRECTORY_SEPARATOR
            . 'Dashboard' . DIRECTORY_SEPARATOR . 'Index.php';

        if (!is_file($view)) {
            throw new RuntimeException('Dashboard view unavailable.');
        }

        require $view;
    }

    /**
     * Rejects the session if it has been idle too long or has existed past
     * the absolute lifetime, regardless of activity.
     */
    private function enforceSessionTimeouts(int $authenticatedAt): void
    {
        $now = time();

        if ($now - $authenticatedAt > self::ABSOLUTE_TIMEOUT_SECONDS) {
            $this->expireSession('Session expired: absolute lifetime exceeded.');
        }

        $lastActivity = $_SESSION['last_activity'] ?? $authenticatedAt;

        if (!is_int($lastActivity) || $now - $lastActivity > self::IDLE_TIMEOUT_SECONDS) {
            $this->expireSession('Session expired: idle timeout exceeded.');
        }
    }

    /**
     * Periodically re-checks the account and role type status against the
     * database. Login-time checks alone can't catch an account being
     * disabled or a role being suspended mid-session; this closes that gap
     * within STATUS_RECHECK_INTERVAL_SECONDS instead of never.
     */
    private function revalidateAccountStatus(int $uid): void
    {
        $lastChecked = $_SESSION['status_checked_at'] ?? 0;

        if (!is_int($lastChecked) || time() - $lastChecked < self::STATUS_RECHECK_INTERVAL_SECONDS) {
            return;
        }

        $user = $this->loginModel->findByUid($uid);

        if ($user === null) {
            $this->expireSession('Session revoked: account no longer exists.');
        }

        $status = strtolower(trim((string) ($user['status'] ?? '')));

        if ($status !== 'active') {
            $this->expireSession('Session revoked: account is no longer active.');
        }

        $roleTypeStatus = strtolower(trim((string) ($user['role_type_status'] ?? '')));

        if ($roleTypeStatus !== 'active') {
            $this->expireSession('Session revoked: role type is no longer active.');
        }

        $_SESSION['status_checked_at'] = time();
    }

    /**
     * Determines which dashboard page to render from the request path.
     *
     * /dashboard          -> overview
     * /dashboard/profile  -> profile
     */
    private function resolvePage(): string
    {
        $requestPath = parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);

        if (!is_string($requestPath)) {
            return 'overview';
        }

        $basePath = App::basePath();

        if ($basePath !== '' && str_starts_with($requestPath, $basePath)) {
            $requestPath = substr($requestPath, strlen($basePath));
        }

        return $requestPath === '/dashboard/profile' ? 'profile' : 'overview';
    }

    /**
     * Logs the reason, destroys the authentication session, and redirects
     * to the login page. Never returns.
     */
    private function expireSession(string $logMessage): never
    {
        LoginActivityLogger::log($logMessage);

        $this->destroyAuthenticationSession();

        $this->redirect('/login');
    }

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

    private function redirect(string $path): never
    {
        header('Location: ' . App::url($path), true, 303);
        exit;
    }
}