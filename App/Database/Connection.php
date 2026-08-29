<?php

declare(strict_types=1);

namespace App\Database;

use App\Config\Database;
use PDO;
use PDOException;
use RuntimeException;

final class Connection
{
    private static ?PDO $connection = null;

    private function __construct()
    {
    }

    public static function get(): PDO
    {
        if (self::$connection instanceof PDO) {
            return self::$connection;
        }

        $config = Database::get();

        $dsn = sprintf(
            '%s:host=%s;port=%s;dbname=%s;charset=%s',
            $config['driver'],
            $config['host'],
            $config['port'],
            $config['database'],
            $config['charset']
        );

        try {
            self::$connection = new PDO(
                $dsn,
                $config['username'],
                $config['password'],
                [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES   => false,
                    PDO::ATTR_STRINGIFY_FETCHES  => false,
                    PDO::ATTR_PERSISTENT         => false,
                ]
            );

            return self::$connection;

        } catch (PDOException $exception) {

            /*
             * Never expose database credentials, DSN details,
             * host information, or raw PDO errors to visitors.
             */
            throw new RuntimeException(
                'Database connection failed.',
                0,
                $exception
            );
        }
    }

    public static function disconnect(): void
    {
        self::$connection = null;
    }
}