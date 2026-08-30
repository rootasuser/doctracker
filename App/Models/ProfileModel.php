<?php

declare(strict_types=1);

namespace App\Models;

use PDO;
use RuntimeException;
use Throwable;

final class ProfileModel extends BaseModel
{
    protected string $table = 'dt_user_tbl';

    /**
     * Finds a user's profile fields by UID.
     */
    public function findByUid(int $uid): ?array
    {
        if ($uid <= 0) {
            return null;
        }

        $sql = "
            SELECT uid, username, email, firstname, lastname, office_type
            FROM {$this->table}
            WHERE uid = :uid
            LIMIT 1
        ";

        $stmt = self::db()->prepare($sql);
        $stmt->execute([':uid' => $uid]);

        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        return is_array($user) ? $user : null;
    }

    public function usernameExists(string $username, int $excludeUid): bool
    {
        $sql = "
            SELECT uid
            FROM {$this->table}
            WHERE username = :username AND uid <> :uid
            LIMIT 1
        ";

        $stmt = self::db()->prepare($sql);
        $stmt->execute([':username' => $username, ':uid' => $excludeUid]);

        return $stmt->fetchColumn() !== false;
    }

    public function emailExists(string $email, int $excludeUid): bool
    {
        $sql = "
            SELECT uid
            FROM {$this->table}
            WHERE email = :email AND uid <> :uid
            LIMIT 1
        ";

        $stmt = self::db()->prepare($sql);
        $stmt->execute([':email' => $email, ':uid' => $excludeUid]);

        return $stmt->fetchColumn() !== false;
    }

    public function verifyPassword(int $uid, string $password): bool
    {
        $sql = "SELECT password FROM {$this->table} WHERE uid = :uid LIMIT 1";

        $stmt = self::db()->prepare($sql);
        $stmt->execute([':uid' => $uid]);

        $hash = $stmt->fetchColumn();

        if (!is_string($hash) || $hash === '') {
            return false;
        }

        return password_verify($password, $hash);
    }

    /**
     * Atomically updates the profile fields and, optionally, the password
     * hash in a single transaction.
     *
     * This used to be orchestrated from ProfileController, which called
     * ProfileModel::db() directly to open the transaction — but db() is
     * protected on BaseModel specifically so that only model classes touch
     * the PDO connection directly. Moving the transaction here keeps that
     * boundary intact: the controller passes in validated data and gets a
     * pass/fail result, without ever reaching into the database layer.
     *
     * @throws RuntimeException if either update fails.
     */
    public function updateProfileAndPassword(
        int $uid,
        string $username,
        string $email,
        string $firstname,
        string $lastname,
        string $officeType,
        ?string $passwordHash
    ): void {
        $pdo = self::db();
        $startedTransaction = !$pdo->inTransaction();

        try {
            if ($startedTransaction) {
                $pdo->beginTransaction();
            }

            if (!$this->updateProfile($uid, $username, $email, $firstname, $lastname, $officeType)) {
                throw new RuntimeException('Unable to update profile.');
            }

            if ($passwordHash !== null && !$this->updatePassword($uid, $passwordHash)) {
                throw new RuntimeException('Unable to update password.');
            }

            if ($startedTransaction) {
                $pdo->commit();
            }
        } catch (Throwable $exception) {
            if ($startedTransaction && $pdo->inTransaction()) {
                $pdo->rollBack();
            }

            throw $exception;
        }
    }

    private function updateProfile(
        int $uid,
        string $username,
        string $email,
        string $firstname,
        string $lastname,
        string $officeType
    ): bool {
        $sql = "
            UPDATE {$this->table}
            SET
                username = :username,
                email = :email,
                firstname = :firstname,
                lastname = :lastname,
                office_type = :office_type
            WHERE uid = :uid
            LIMIT 1
        ";

        $stmt = self::db()->prepare($sql);

        return $stmt->execute([
            ':username'    => $username,
            ':email'       => $email,
            ':firstname'   => $firstname,
            ':lastname'    => $lastname,
            ':office_type' => $officeType,
            ':uid'         => $uid,
        ]);
    }

    private function updatePassword(int $uid, string $passwordHash): bool
    {
        $sql = "UPDATE {$this->table} SET password = :password WHERE uid = :uid LIMIT 1";

        $stmt = self::db()->prepare($sql);

        return $stmt->execute([
            ':password' => $passwordHash,
            ':uid'      => $uid,
        ]);
    }
}