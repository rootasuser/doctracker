<?php

declare(strict_types=1);

namespace App\Core;

use RuntimeException;

final class Env
{
    private static bool $loaded = false;

    private function __construct()
    {
    }

    public static function load(string $file): void
    {
        if (self::$loaded) {
            return;
        }

        if (!is_file($file) || !is_readable($file)) {
            throw new RuntimeException(
                'Environment configuration file is unavailable.'
            );
        }

        $lines = file(
            $file,
            FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES
        );

        if ($lines === false) {
            throw new RuntimeException(
                'Unable to read environment configuration.'
            );
        }

        foreach ($lines as $line) {
            $line = trim($line);

            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            if (!str_contains($line, '=')) {
                continue;
            }

            [$key, $value] = explode('=', $line, 2);

            $key = trim($key);
            $value = trim($value);

            if ($key === '') {
                continue;
            }

            /*
             * Remove matching single or double quotes.
             */
            if (
                strlen($value) >= 2 &&
                (
                    (
                        $value[0] === '"' &&
                        $value[strlen($value) - 1] === '"'
                    ) ||
                    (
                        $value[0] === "'" &&
                        $value[strlen($value) - 1] === "'"
                    )
                )
            ) {
                $value = substr(
                    $value,
                    1,
                    -1
                );
            }

            /*
             * Do not overwrite an existing environment variable.
             */
            if (getenv($key) !== false) {
                continue;
            }

            putenv($key . '=' . $value);

            $_ENV[$key] = $value;
        }

        self::$loaded = true;
    }

    public static function get(
        string $key,
        ?string $default = null
    ): ?string {
        $value = getenv($key);

        if ($value === false) {
            return $default;
        }

        return $value;
    }

    public static function required(string $key): string
    {
        $value = self::get($key);

        if ($value === null || $value === '') {
            throw new RuntimeException(
                sprintf(
                    'Required environment variable "%s" is missing.',
                    $key
                )
            );
        }

        return $value;
    }

    public static function boolean(
        string $key,
        bool $default = false
    ): bool {
        $value = self::get($key);

        if ($value === null) {
            return $default;
        }

        return filter_var(
            $value,
            FILTER_VALIDATE_BOOLEAN,
            FILTER_NULL_ON_FAILURE
        ) ?? $default;
    }
}