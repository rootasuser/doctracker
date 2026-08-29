<?php

declare(strict_types=1);

namespace App\Controllers;

use RuntimeException;

final class HomeController
{
    public function index(): void
    {
        $view = APP_PATH
            . DIRECTORY_SEPARATOR
            . 'Views'
            . DIRECTORY_SEPARATOR
            . 'Templates'
            . DIRECTORY_SEPARATOR
            . 'Login.php';

        if (!is_file($view)) {
            throw new RuntimeException(
                'Login view not found.'
            );
        }

        require $view;
    }
}