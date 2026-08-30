<?php

declare(strict_types=1);

use App\Config\App;
use App\Core\Security\Csrf;

$cssVersion = @filemtime(PUBLIC_PATH . '/assets/css/app.css') ?: time();

/*
|--------------------------------------------------------------------------
| Dashboard Session Data
|--------------------------------------------------------------------------
*/

$username = htmlspecialchars(
    (string) ($_SESSION['username'] ?? ''),
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

$roleTypeName = htmlspecialchars(
    (string) ($_SESSION['role_type_name'] ?? ''),
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

$roleTypeCategory = strtolower(
    trim(
        (string) ($_SESSION['role_type_category'] ?? '')
    )
);

/*
|--------------------------------------------------------------------------
| Require Valid Session Role
|--------------------------------------------------------------------------
|
| The role was verified during authentication and stored
| in the authenticated session.
|
*/

if ($roleTypeCategory === '') {
    throw new \RuntimeException(
        'Authenticated session has no role type category.'
    );
}

/*
|--------------------------------------------------------------------------
| Dashboard Content
|--------------------------------------------------------------------------
*/

$page = strtolower(
    trim(
        (string) ($page ?? 'overview')
    )
);

$contentView = match ($page) {

    'overview' =>
        APP_PATH
        . DIRECTORY_SEPARATOR
        . 'Views'
        . DIRECTORY_SEPARATOR
        . 'Templates'
        . DIRECTORY_SEPARATOR
        . 'Overview.php',

    'profile' =>
        APP_PATH
        . DIRECTORY_SEPARATOR
        . 'Views'
        . DIRECTORY_SEPARATOR
        . 'Templates'
        . DIRECTORY_SEPARATOR
        . 'Profile.php',

    default =>
        throw new \RuntimeException(
            'Dashboard page unavailable.'
        ),
};

if (!is_file($contentView)) {
    throw new \RuntimeException(
        'Dashboard content view unavailable.'
    );
}

/*
|--------------------------------------------------------------------------
| Safe URL Helper
|--------------------------------------------------------------------------
*/

$url = static function (string $path): string {

    return htmlspecialchars(
        App::url($path),
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1"
    >

    <meta
        name="robots"
        content="noindex, nofollow, noarchive"
    >

    <title>
        DocTracker
    </title>
    <link rel="stylesheet" href="<?= $url('/Public/assets/css/app.css'); ?>?v=<?= $cssVersion; ?>">

</head>

<body>

<header>

    <h1>
        DocTracker
    </h1>

    <p>
        Welcome,
        <?= $username; ?>
    </p>

    <p>
        Organization:
        <?= $roleTypeName; ?>
    </p>

    <p>
        Account Type:
        <?= htmlspecialchars(
            ucfirst($roleTypeCategory),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        ); ?>
    </p>

    <nav>

        <!-- ==========================================================
             Common Navigation
             ========================================================== -->

        <a href="<?= $url('/dashboard'); ?>">
            Overview
        </a>

        <a href="<?= $url('/dashboard/profile'); ?>">
            Profile
        </a>


        <!-- ==========================================================
             School Navigation
             ========================================================== -->

        <?php if ($roleTypeCategory === 'school'): ?>

            <h3>
                School
            </h3>

            <a href="<?= $url('/dashboard/documents'); ?>">
                Documents
            </a>

            <a href="<?= $url('/dashboard/students'); ?>">
                Students
            </a>

            <a href="<?= $url('/dashboard/teachers'); ?>">
                Teachers
            </a>

            <a href="<?= $url('/dashboard/records'); ?>">
                School Records
            </a>

        <?php endif; ?>


        <!-- ==========================================================
             Office Navigation
             ========================================================== -->

        <?php if ($roleTypeCategory === 'office'): ?>

            <h3>
                Office
            </h3>

            <a href="<?= $url('/dashboard/documents'); ?>">
                Documents
            </a>

            <a href="<?= $url('/dashboard/records'); ?>">
                Records
            </a>

            <a href="<?= $url('/dashboard/reports'); ?>">
                Reports
            </a>

            <a href="<?= $url('/dashboard/users'); ?>">
                Users
            </a>

        <?php endif; ?>


        <!-- ==========================================================
             Company Navigation
             ========================================================== -->

        <?php if ($roleTypeCategory === 'company'): ?>

            <h3>
                Company
            </h3>

            <a href="<?= $url('/dashboard/documents'); ?>">
                Documents
            </a>

            <a href="<?= $url('/dashboard/employees'); ?>">
                Employees
            </a>

            <a href="<?= $url('/dashboard/reports'); ?>">
                Reports
            </a>

        <?php endif; ?>


        <!-- ==========================================================
             Organization Navigation
             ========================================================== -->

        <?php if ($roleTypeCategory === 'organization'): ?>

            <h3>
                Organization
            </h3>

            <a href="<?= $url('/dashboard/documents'); ?>">
                Documents
            </a>

            <a href="<?= $url('/dashboard/members'); ?>">
                Members
            </a>

            <a href="<?= $url('/dashboard/reports'); ?>">
                Reports
            </a>

        <?php endif; ?>


        <!-- ==========================================================
             Other
             ========================================================== -->

        <?php if ($roleTypeCategory === 'other'): ?>

            <h3>
                General
            </h3>

            <a href="<?= $url('/dashboard/documents'); ?>">
                Documents
            </a>

        <?php endif; ?>


        <!-- ==========================================================
             Logout
             ========================================================== -->

        <form
            method="POST"
            action="<?= $url('/logout'); ?>"
        >

            <?= Csrf::field(); ?>

            <button type="submit">
                Logout
            </button>

        </form>

    </nav>

</header>


<main>

    <?php require $contentView; ?>

</main>

</body>

</html>

