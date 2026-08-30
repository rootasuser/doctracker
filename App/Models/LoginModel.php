<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Logging\LoginActivityLogger;
use PDO;
use PDOException;
use PDOStatement;
use RuntimeException;

final class LoginModel extends BaseModel
{
    protected string $table = 'dt_user_tbl';

    private string $roleTypeTable      = 'dt_role_type_tbl';
    private string $rememberTokenTable = 'dt_remember_token_tbl';

    /**
     * Retrieves a user's authentication data (account status, role type,
     * and role type status) by username or email.
     */
    public function findByUsernameOrEmail(string $usernameOrEmail): ?array
    {
        $sql = "
            SELECT
                u.uid, u.role_type_uid, u.username, u.email, u.password, u.status,
                r.role_type_name, r.role_type_category, r.status AS role_type_status
            FROM {$this->table} AS u
            INNER JOIN {$this->roleTypeTable} AS r ON r.role_type_uid = u.role_type_uid
            WHERE u.username = :username OR u.email = :email
            LIMIT 1
        ";

        return $this->fetchOne($sql, [
            ':username' => [$usernameOrEmail, PDO::PARAM_STR],
            ':email'    => [$usernameOrEmail, PDO::PARAM_STR],
        ], 'Failed to retrieve user authentication data.');
    }

    /**
     * Updates a user's password hash.
     *
     * Returns false (rather than throwing) on failure — the caller
     * (LoginController) intentionally never blocks an otherwise valid
     * login just because a background rehash failed.
     */
    public function updatePasswordHash(int $uid, string $passwordHash): bool
    {
        if ($uid <= 0 || $passwordHash === '') {
            return false;
        }

        $sql = "UPDATE {$this->table} SET password = :password WHERE uid = :uid LIMIT 1";

        $statement = $this->run($sql, [
            ':password' => [$passwordHash, PDO::PARAM_STR],
            ':uid'      => [$uid, PDO::PARAM_INT],
        ], 'Failed to update password hash.', throwOnFailure: false);

        // rowCount() is never negative for an UPDATE, so ">= 0" was always
        // true even when no row matched. Only report success if a row
        // actually changed.
        return $statement !== null && $statement->rowCount() > 0;
    }

    /**
     * Retrieves a role type's name, category, and status.
     */
    public function getRoleType(int $roleTypeUid): ?array
    {
        if ($roleTypeUid <= 0) {
            return null;
        }

        $sql = "
            SELECT role_type_uid, role_type_name, role_type_category, status
            FROM {$this->roleTypeTable}
            WHERE role_type_uid = :role_type_uid
            LIMIT 1
        ";

        return $this->fetchOne(
            $sql,
            [':role_type_uid' => [$roleTypeUid, PDO::PARAM_INT]],
            'Failed to retrieve role type data.'
        );
    }

    /**
     * Retrieves a user's account status.
     */
    public function getStatus(int $uid): ?string
    {
        if ($uid <= 0) {
            return null;
        }

        $sql = "SELECT status FROM {$this->table} WHERE uid = :uid LIMIT 1";

        $status = $this->run(
            $sql,
            [':uid' => [$uid, PDO::PARAM_INT]],
            'Failed to retrieve account status.'
        )->fetchColumn();

        return $status !== false ? (string) $status : null;
    }

    /**
     * Atomically replaces a user's remember-me token: deletes the
     * previous token(s) and inserts the new one in a single transaction.
     *
     * This closes the race window that existed when delete and create
     * were issued as two separate statements (e.g. between a fresh login
     * and a concurrent remember-me rotation for the same account), which
     * could otherwise leave zero or two live tokens momentarily visible.
     *
     * @param string|null $oldTokenHash If provided, only that specific
     *   token is removed (used when rotating a single known token from
     *   RememberMe::authenticate()). If null, all tokens for the account
     *   are removed (used on fresh password login).
     */
    public function replaceRememberToken(
        int $uid,
        string $newTokenHash,
        string $expiresAt,
        ?string $oldTokenHash = null
    ): void {
        $pdo = self::db();
        $startedTransaction = !$pdo->inTransaction();

        try {
            if ($startedTransaction) {
                $pdo->beginTransaction();
            }

            if ($oldTokenHash !== null) {
                $this->run(
                    "DELETE FROM {$this->rememberTokenTable} WHERE token_hash = :token_hash",
                    [':token_hash' => [$oldTokenHash, PDO::PARAM_STR]],
                    'Failed to delete remember-me token.'
                );
            } else {
                $this->run(
                    "DELETE FROM {$this->rememberTokenTable} WHERE user_uid = :user_uid",
                    [':user_uid' => [$uid, PDO::PARAM_INT]],
                    'Failed to delete remember-me tokens.'
                );
            }

            $this->run(
                "INSERT INTO {$this->rememberTokenTable} (user_uid, token_hash, expires_at)
                 VALUES (:user_uid, :token_hash, :expires_at)",
                [
                    ':user_uid'    => [$uid, PDO::PARAM_INT],
                    ':token_hash'  => [$newTokenHash, PDO::PARAM_STR],
                    ':expires_at'  => [$expiresAt, PDO::PARAM_STR],
                ],
                'Failed to create remember-me token.'
            );

            if ($startedTransaction) {
                $pdo->commit();
            }
        } catch (PDOException $exception) {
            if ($startedTransaction && $pdo->inTransaction()) {
                $pdo->rollBack();
            }

            LoginActivityLogger::log('Failed to replace remember-me token.', $exception);

            throw new RuntimeException('Unable to replace remember-me token.', 0, $exception);
        }
    }

    /**
     * Removes all remember-me tokens belonging to a specific user.
     */
    public function deleteRememberTokens(int $uid): void
    {
        $this->run(
            "DELETE FROM {$this->rememberTokenTable} WHERE user_uid = :user_uid",
            [':user_uid' => [$uid, PDO::PARAM_INT]],
            'Failed to delete remember-me tokens.'
        );
    }

    /**
     * Removes a single remember-me token.
     */
    public function deleteRememberToken(string $tokenHash): void
    {
        $this->run(
            "DELETE FROM {$this->rememberTokenTable} WHERE token_hash = :token_hash",
            [':token_hash' => [$tokenHash, PDO::PARAM_STR]],
            'Failed to delete remember-me token.'
        );
    }

    /**
     * Removes expired remember-me tokens. Best-effort cleanup: failures
     * are logged but never thrown.
     */
    public function deleteExpiredRememberTokens(): void
    {
        $this->run(
            "DELETE FROM {$this->rememberTokenTable} WHERE expires_at <= NOW()",
            [],
            'Failed to clean expired remember-me tokens.',
            throwOnFailure: false
        );
    }

    /**
     * Finds a remember-me token along with the associated user and role
     * type data needed to validate it.
     */
    public function findRememberToken(string $tokenHash): ?array
    {
        $sql = "
            SELECT
                rt.remember_token_uid, rt.user_uid, rt.expires_at,
                u.uid, u.role_type_uid, u.username, u.email, u.status,
                r.role_type_name, r.role_type_category, r.status AS role_type_status
            FROM {$this->rememberTokenTable} AS rt
            INNER JOIN {$this->table} AS u ON u.uid = rt.user_uid
            INNER JOIN {$this->roleTypeTable} AS r ON r.role_type_uid = u.role_type_uid
            WHERE rt.token_hash = :token_hash
            LIMIT 1
        ";

        return $this->fetchOne(
            $sql,
            [':token_hash' => [$tokenHash, PDO::PARAM_STR]],
            'Failed to retrieve remember-me token.'
        );
    }

    /**
     * Finds a user by UID, along with role type data.
     */
    public function findByUid(int $uid): ?array
    {
        $sql = "
            SELECT
                u.uid, u.role_type_uid, u.username, u.email, u.password, u.status,
                r.role_type_name, r.role_type_category, r.status AS role_type_status
            FROM {$this->table} AS u
            INNER JOIN {$this->roleTypeTable} AS r ON r.role_type_uid = u.role_type_uid
            WHERE u.uid = :uid
            LIMIT 1
        ";

        return $this->fetchOne(
            $sql,
            [':uid' => [$uid, PDO::PARAM_INT]],
            'Failed to retrieve user by UID.'
        );
    }

    /**
     * Runs a SELECT and returns a single row, or null if none matched.
     *
     * @param array<string, array{0: mixed, 1: int}> $params Map of
     *   ":placeholder" => [value, PDO::PARAM_* type].
     */
    private function fetchOne(string $sql, array $params, string $errorMessage): ?array
    {
        $row = $this->run($sql, $params, $errorMessage)->fetch(PDO::FETCH_ASSOC);

        return $row !== false ? $row : null;
    }

    /**
     * Prepares, binds, and executes a statement, centralizing the
     * error-logging and failure-handling that every query needs.
     *
     * @param array<string, array{0: mixed, 1: int}> $params Map of
     *   ":placeholder" => [value, PDO::PARAM_* type].
     */
    private function run(
        string $sql,
        array $params,
        string $errorMessage,
        bool $throwOnFailure = true
    ): ?PDOStatement {
        try {
            $statement = self::db()->prepare($sql);

            foreach ($params as $placeholder => [$value, $type]) {
                $statement->bindValue($placeholder, $value, $type);
            }

            $statement->execute();

            return $statement;
        } catch (PDOException $exception) {
            LoginActivityLogger::log($errorMessage, $exception);

            if ($throwOnFailure) {
                throw new RuntimeException($errorMessage, 0, $exception);
            }

            return null;
        }
    }
}