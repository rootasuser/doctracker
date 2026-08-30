<?php

declare(strict_types=1);

use App\Config\App;
use App\Core\Security\Csrf;

$profileError = $_SESSION['profile_error'] ?? null;

if ($profileError !== null) {
    unset($_SESSION['profile_error']);
}

$profileSuccess = $_SESSION['profile_success'] ?? null;

if ($profileSuccess !== null) {
    unset($_SESSION['profile_success']);
}

?>

<section>

    <h2>
        My Profile
    </h2>

    <?php if (
        is_string($profileError) &&
        $profileError !== ''
    ): ?>

        <div role="alert">

            <?= htmlspecialchars(
                $profileError,
                ENT_QUOTES | ENT_SUBSTITUTE,
                'UTF-8'
            ); ?>

        </div>

    <?php endif; ?>


    <?php if (
        is_string($profileSuccess) &&
        $profileSuccess !== ''
    ): ?>

        <div role="status">

            <?= htmlspecialchars(
                $profileSuccess,
                ENT_QUOTES | ENT_SUBSTITUTE,
                'UTF-8'
            ); ?>

        </div>

    <?php endif; ?>


    <form
        method="POST"
        action="<?= htmlspecialchars(
            App::url('/dashboard/profile'),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        ); ?>"
    >

        <?= Csrf::field(); ?>


        <fieldset>

            <legend>
                Personal Information
            </legend>


            <div>

                <label for="firstname">
                    First Name
                </label>

                <input
                    type="text"
                    id="firstname"
                    name="firstname"
                    maxlength="255"
                    autocomplete="given-name"
                    value="<?= $firstname; ?>"
                >

            </div>


            <div>

                <label for="lastname">
                    Last Name
                </label>

                <input
                    type="text"
                    id="lastname"
                    name="lastname"
                    maxlength="255"
                    autocomplete="family-name"
                    value="<?= $lastname; ?>"
                >

            </div>


            <div>

                <label for="office_type">
                    Office Type
                </label>

                <input
                    type="text"
                    id="office_type"
                    name="office_type"
                    maxlength="255"
                    autocomplete="organization-title"
                    value="<?= $officeType; ?>"
                >

            </div>

        </fieldset>


        <fieldset>

            <legend>
                Account Information
            </legend>


            <div>

                <label for="username">
                    Username
                </label>

                <input
                    type="text"
                    id="username"
                    name="username"
                    minlength="3"
                    maxlength="100"
                    pattern="[A-Za-z0-9._-]+"
                    autocomplete="username"
                    required
                    value="<?= $username; ?>"
                >

            </div>


            <div>

                <label for="email">
                    Email
                </label>

                <input
                    type="email"
                    id="email"
                    name="email"
                    maxlength="254"
                    autocomplete="email"
                    required
                    value="<?= $email; ?>"
                >

            </div>

        </fieldset>


        <fieldset>

            <legend>
                Change Password
            </legend>

            <p>
                Leave these fields empty if you do not want
                to change your password.
            </p>


            <div>

                <label for="current_password">
                    Current Password
                </label>

                <input
                    type="password"
                    id="current_password"
                    name="current_password"
                    autocomplete="current-password"
                >

            </div>


            <div>

                <label for="new_password">
                    New Password
                </label>

                <input
                    type="password"
                    id="new_password"
                    name="new_password"
                    minlength="12"
                    maxlength="4096"
                    autocomplete="new-password"
                >

            </div>


            <div>

                <label for="confirm_password">
                    Confirm New Password
                </label>

                <input
                    type="password"
                    id="confirm_password"
                    name="confirm_password"
                    minlength="12"
                    maxlength="4096"
                    autocomplete="new-password"
                >

            </div>

        </fieldset>


        <button type="submit">
            Save Changes
        </button>

    </form>

</section>