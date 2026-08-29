<?php

declare(strict_types=1);

namespace App\Models;

use App\Database\Connection;
use PDO;

abstract class BaseModel
{
    /**
     * Get the application's database connection.
     */
    protected static function db(): PDO
    {
        return Connection::get();
    }
}