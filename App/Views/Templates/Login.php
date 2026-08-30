<?php

declare(strict_types=1);

use App\Config\App;
use App\Core\Security\Csrf;

$loginError = $_SESSION['login_error'] ?? null;

if ($loginError !== null) {
    unset($_SESSION['login_error']);
}

?>

<!DOCTYPE html>

<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1"
    >

    <title>Login · DocTracker</title>

</head>

<body>

<?php if (is_string($loginError) && $loginError !== ''): ?>

    <div role="alert">
        <?= htmlspecialchars(
            $loginError,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        ); ?>
    </div>

<?php endif; ?>

<form
    method="POST"
    action="<?= htmlspecialchars(
        App::url('/login'),
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    ) ?>"
>

    <?= Csrf::field(); ?>

    <input
        type="text"
        name="usernameOrEmail"
        autocomplete="username"
        required
    >

    <input
        type="password"
        name="password"
        autocomplete="current-password"
        required
    >

    <div>
    <label>
        <input
            type="checkbox"
            name="remember_me"
            value="1"
        >

        Remember me for 30 days
    </label>
</div>

    <button type="submit">
        Sign In
    </button>

</form>

</body>

</html>

