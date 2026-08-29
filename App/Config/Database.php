<?php

declare(strict_types=1);

namespace App\Config;

use App\Core\Env;

final class Database
{
    private function __construct()
    {
    }

    public static function get(): array
    {
        return [
            'driver'   => 'mysql',
            'host'     => Env::required('DB_HOST'),
            'port'     => Env::get('DB_PORT', '3306'),
            'database' => Env::required('DB_NAME'),
            'username' => Env::required('DB_USERNAME'),
            'password' => Env::get('DB_PASSWORD', ''),
            'charset'  => Env::get('DB_CHARSET', 'utf8mb4'),
        ];
    }
}