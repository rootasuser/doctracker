<?php

declare(strict_types=1);

namespace App\Core\Logging;

use Throwable;

/**
 * Single source of truth for writing to Logs/Login.log.
 *
 * Previously this logic was duplicated (with slightly different formats)
 * in both LoginController and LoginModel. Centralizing it means the log
 * format, directory-creation handling, and redaction rules only need to
 * be maintained in one place.
 *
 * NEVER log: passwords, password hashes, CSRF tokens, session IDs,
 * remember-me tokens, POST data, or request headers.
 */
final class LoginActivityLogger
{
    private const LOG_FILE = APP_PATH . DIRECTORY_SEPARATOR . 'Logs' . DIRECTORY_SEPARATOR . 'Login.log';

    private function __construct()
    {
    }

    public static function log(string $message, ?Throwable $exception = null): void
    {
        $directory = dirname(self::LOG_FILE);

        // Race-safe: if another process wins the mkdir race, that's fine as
        // long as the directory exists afterward.
        if (!is_dir($directory) && !@mkdir($directory, 0750, true) && !is_dir($directory)) {
            error_log('[DocTracker] Unable to create login log directory.');
            return;
        }

        $requestUri = strtok((string) ($_SERVER['REQUEST_URI'] ?? 'UNKNOWN'), '?');

        if ($requestUri === false) {
            $requestUri = 'UNKNOWN';
        }

        $ipAddress = $_SERVER['REMOTE_ADDR'] ?? '';

        if (filter_var($ipAddress, FILTER_VALIDATE_IP) === false) {
            $ipAddress = 'UNKNOWN';
        }

        $logMessage = sprintf(
            '[%s] %s | METHOD=%s | URI=%s | IP=%s | SESSION=%s',
            date('Y-m-d H:i:s'),
            $message,
            $_SERVER['REQUEST_METHOD'] ?? 'UNKNOWN',
            $requestUri,
            $ipAddress,
            session_status() === PHP_SESSION_ACTIVE ? 'ACTIVE' : 'INACTIVE'
        );

        if ($exception !== null) {
            $logMessage .= sprintf(
                ' | EXCEPTION=%s | FILE=%s | LINE=%d',
                $exception->getMessage(),
                $exception->getFile(),
                $exception->getLine()
            );
        }

        $logMessage .= PHP_EOL;

        // LOCK_EX serializes concurrent writers so log lines from parallel
        // requests aren't interleaved.
        if (file_put_contents(self::LOG_FILE, $logMessage, FILE_APPEND | LOCK_EX) === false) {
            error_log('[DocTracker] Unable to write Login.log.');
        }
    }
}