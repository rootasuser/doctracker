<?php

declare(strict_types=1);

namespace App\Config;

final class App
{
    private function __construct()
    {
    }

    /**
     * Return the application's base URL path.
     *
     * Example:
     * http://localhost/doctracker/
     *
     * returns:
     * /doctracker
     */
    public static function basePath(): string
    {
        $scriptName = str_replace(
            '\\',
            '/',
            (string) (
                $_SERVER['SCRIPT_NAME'] ?? ''
            )
        );

        $basePath = dirname($scriptName);

        if (
            $basePath === '/' ||
            $basePath === '\\' ||
            $basePath === '.'
        ) {
            return '';
        }

        return rtrim(
            $basePath,
            '/'
        );
    }

    /**
     * Generate an application-relative URL.
     *
     * Example:
     * App::url('/login')
     *
     * returns:
     * /doctracker/login
     */
    public static function url(
        string $path = '/'
    ): string {
        $basePath = self::basePath();

        $path = '/' . ltrim(
            $path,
            '/'
        );

        return $basePath . $path;
    }
}