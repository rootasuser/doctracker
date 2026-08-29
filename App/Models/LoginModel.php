<?php

declare(strict_types=1);

namespace App\Models;

use PDO;
use PDOException;
use RuntimeException;

final class LoginModel extends BaseModel
{
    /*
    |--------------------------------------------------------------------------
    | Database Tables
    |--------------------------------------------------------------------------
    */

    protected string $table = 'dt_user_tbl';

    private string $roleTypeTable = 'dt_role_type_tbl';

    /*
    |--------------------------------------------------------------------------
    | Log File
    |--------------------------------------------------------------------------
    */

    private const LOG_FILE =
        APP_PATH . DIRECTORY_SEPARATOR .
        'Logs' . DIRECTORY_SEPARATOR .
        'Login.log';

    /*
    |--------------------------------------------------------------------------
    | Find User By Username Or Email
    |--------------------------------------------------------------------------
    |
    | Retrieves:
    |
    | - User information
    | - Account status
    | - Role type information
    | - Role type status
    |
    */

    public function findByUsernameOrEmail(
        string $usernameOrEmail
    ): ?array {
        $sql = "
            SELECT
                u.uid,
                u.role_type_uid,
                u.username,
                u.email,
                u.password,
                u.status,

                r.role_type_name,
                r.role_type_category,
                r.status AS role_type_status

            FROM {$this->table} AS u

            INNER JOIN {$this->roleTypeTable} AS r
                ON r.role_type_uid = u.role_type_uid

            WHERE u.username = :username
               OR u.email = :email

            LIMIT 1
        ";

        try {
            $statement = self::db()->prepare($sql);

            $statement->bindValue(
                ':username',
                $usernameOrEmail,
                PDO::PARAM_STR
            );

            $statement->bindValue(
                ':email',
                $usernameOrEmail,
                PDO::PARAM_STR
            );

            $statement->execute();

            $user = $statement->fetch(
                PDO::FETCH_ASSOC
            );

            return $user !== false
                ? $user
                : null;

        } catch (PDOException $exception) {
            $this->logError(
                'Failed to retrieve user authentication data.',
                $exception
            );

            throw new RuntimeException(
                'Unable to retrieve user authentication data.',
                0,
                $exception
            );
        }
    }

    /*
    |--------------------------------------------------------------------------
    | Update Password Hash
    |--------------------------------------------------------------------------
    */

    public function updatePasswordHash(
        int $uid,
        string $passwordHash
    ): bool {
        if ($uid <= 0 || $passwordHash === '') {
            return false;
        }

        $sql = "
            UPDATE {$this->table}

            SET password = :password

            WHERE uid = :uid

            LIMIT 1
        ";

        try {
            $statement = self::db()->prepare($sql);

            $statement->bindValue(
                ':password',
                $passwordHash,
                PDO::PARAM_STR
            );

            $statement->bindValue(
                ':uid',
                $uid,
                PDO::PARAM_INT
            );

            $statement->execute();

            return $statement->rowCount() >= 0;

        } catch (PDOException $exception) {
            $this->logError(
                'Failed to update password hash.',
                $exception
            );

            /*
             * Do not expose database details to the browser.
             *
             * The controller intentionally does not block
             * a valid login when password rehashing fails.
             */

            return false;
        }
    }

    /*
    |--------------------------------------------------------------------------
    | Get Role Type
    |--------------------------------------------------------------------------
    */

    public function getRoleType(
        int $roleTypeUid
    ): ?array {
        if ($roleTypeUid <= 0) {
            return null;
        }

        $sql = "
            SELECT
                role_type_uid,
                role_type_name,
                role_type_category,
                status

            FROM {$this->roleTypeTable}

            WHERE role_type_uid = :role_type_uid

            LIMIT 1
        ";

        try {
            $statement = self::db()->prepare($sql);

            $statement->bindValue(
                ':role_type_uid',
                $roleTypeUid,
                PDO::PARAM_INT
            );

            $statement->execute();

            $roleType = $statement->fetch(
                PDO::FETCH_ASSOC
            );

            return $roleType !== false
                ? $roleType
                : null;

        } catch (PDOException $exception) {
            $this->logError(
                'Failed to retrieve role type data.',
                $exception
            );

            throw new RuntimeException(
                'Unable to retrieve role type data.',
                0,
                $exception
            );
        }
    }

    /*
    |--------------------------------------------------------------------------
    | Get Account Status
    |--------------------------------------------------------------------------
    */

    public function getStatus(
        int $uid
    ): ?string {
        if ($uid <= 0) {
            return null;
        }

        $sql = "
            SELECT
                status

            FROM {$this->table}

            WHERE uid = :uid

            LIMIT 1
        ";

        try {
            $statement = self::db()->prepare($sql);

            $statement->bindValue(
                ':uid',
                $uid,
                PDO::PARAM_INT
            );

            $statement->execute();

            $status = $statement->fetchColumn();

            return $status !== false
                ? (string) $status
                : null;

        } catch (PDOException $exception) {
            $this->logError(
                'Failed to retrieve account status.',
                $exception
            );

            throw new RuntimeException(
                'Unable to retrieve account status.',
                0,
                $exception
            );
        }
    }

    /*
    |--------------------------------------------------------------------------
    | Login Error Logger
    |--------------------------------------------------------------------------
    |
    | NEVER log:
    |
    | - Passwords
    | - Password hashes
    | - CSRF tokens
    | - Session IDs
    | - Authentication tokens
    | - POST data
    | - Request headers
    |
    */

    private function logError(
        string $message,
        ?PDOException $exception = null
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

        $requestMethod = (
            $_SERVER['REQUEST_METHOD'] ?? 'UNKNOWN'
        );

        /*
        |--------------------------------------------------------------------------
        | Request URI
        |--------------------------------------------------------------------------
        |
        | Remove query string.
        |
        */

        $requestUri = (
            $_SERVER['REQUEST_URI'] ?? 'UNKNOWN'
        );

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

        $ipAddress = (
            $_SERVER['REMOTE_ADDR'] ?? ''
        );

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
        | Build Log Message
        |--------------------------------------------------------------------------
        */

        $logMessage = sprintf(
            '[%s] ERROR: %s | METHOD=%s | URI=%s | IP=%s',
            $timestamp,
            $message,
            $requestMethod,
            $requestUri,
            $ipAddress
        );

        /*
        |--------------------------------------------------------------------------
        | Exception Details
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

