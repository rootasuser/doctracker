
-- ============================================================
-- DocTracker Database
-- ============================================================

CREATE DATABASE IF NOT EXISTS doctracker_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE doctracker_db;


-- ============================================================
-- School / Office Table
-- ============================================================
--
-- This table contains the school or office assigned to a user.
--
-- Examples:
--
-- 1 | Bayawan City National High School | school
-- 2 | DepEd Bayawan City                 | office
--
-- ============================================================

CREATE TABLE IF NOT EXISTS dt_role_type_tbl (

    role_type_uid INT UNSIGNED NOT NULL AUTO_INCREMENT,

    role_type_name VARCHAR(255) NOT NULL,

    role_type_category VARCHAR(20) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at DATETIME NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    updated_at DATETIME NOT NULL
        DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (role_type_uid),

    UNIQUE KEY uq_dt_role_type_name (
        role_type_name
    ),

    KEY idx_dt_role_type_category (
        role_type_category
    ),

    KEY idx_dt_role_type_status (
        status
    ),

    CONSTRAINT chk_dt_role_type_category
        CHECK (
            role_type_category IN (
                'school',
                'office'
            )
        ),

    CONSTRAINT chk_dt_role_type_status
        CHECK (
            status IN (
                'active',
                'inactive',
                'disabled'
            )
        )

)
ENGINE=InnoDB
DEFAULT CHARACTER SET=utf8mb4
COLLATE=utf8mb4_unicode_ci;


-- ============================================================
-- User Table
-- ============================================================
--
-- Each user belongs to exactly one school or office.
--
-- dt_user_tbl.role_type_uid
--          ↓
-- dt_role_type_tbl.role_type_uid
--
-- ============================================================

CREATE TABLE IF NOT EXISTS dt_user_tbl (

    uid INT UNSIGNED NOT NULL AUTO_INCREMENT,

    role_type_uid INT UNSIGNED NOT NULL,

    username VARCHAR(100) NOT NULL,

    email VARCHAR(254) NOT NULL,

    password VARCHAR(255) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at DATETIME NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    updated_at DATETIME NOT NULL
        DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (uid),

    UNIQUE KEY uq_dt_user_username (
        username
    ),

    UNIQUE KEY uq_dt_user_email (
        email
    ),

    KEY idx_dt_user_role_type (
        role_type_uid
    ),

    KEY idx_dt_user_status (
        status
    ),

    CONSTRAINT fk_dt_user_role_type
        FOREIGN KEY (role_type_uid)
        REFERENCES dt_role_type_tbl (
            role_type_uid
        )
        ON UPDATE CASCADE
        ON DELETE RESTRICT,

    CONSTRAINT chk_dt_user_status
        CHECK (
            status IN (
                'active',
                'inactive',
                'suspended',
                'disabled'
            )
        )

)
ENGINE=InnoDB
DEFAULT CHARACTER SET=utf8mb4
COLLATE=utf8mb4_unicode_ci;


-- ============================================================
-- School / Office Data
-- ============================================================

INSERT INTO dt_role_type_tbl (
    role_type_name,
    role_type_category,
    status
) VALUES
(
    'Bayawan City National High School',
    'school',
    'active'
),
(
    'DepEd Bayawan City',
    'office',
    'active'
);


-- ============================================================
-- Default Administrator
-- ============================================================
--
-- role_type_uid = 1
--
-- This means the administrator belongs to:
--
-- Bayawan City National High School
--
-- IMPORTANT:
-- The password below must be an Argon2id hash generated
-- specifically for your administrator password.
--
-- ============================================================

INSERT INTO dt_user_tbl (
    role_type_uid,
    username,
    email,
    password,
    status
) VALUES (
    1,
    'admin',
    'admin@gmail.com',
    '$argon2id$v=19$m=65536,t=4,p=1$bnMwb3NMdTQ4NERaSHV6eA$5AvRFwM+FiiauLsPNXChuQqZKcDD0XB0G+FTLZNZ3pI',
    'active'
);


CREATE TABLE IF NOT EXISTS dt_remember_token_tbl (

    remember_token_uid BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    user_uid INT UNSIGNED NOT NULL,

    token_hash CHAR(64) NOT NULL,

    expires_at DATETIME NOT NULL,

    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,

    last_used_at DATETIME NULL,

    PRIMARY KEY (remember_token_uid),

    UNIQUE KEY uq_dt_remember_token_hash (
        token_hash
    ),

    KEY idx_dt_remember_user (
        user_uid
    ),

    KEY idx_dt_remember_expires (
        expires_at
    ),

    CONSTRAINT fk_dt_remember_user
        FOREIGN KEY (user_uid)
        REFERENCES dt_user_tbl (uid)
        ON UPDATE CASCADE
        ON DELETE CASCADE

)
ENGINE=InnoDB
DEFAULT CHARACTER SET=utf8mb4
COLLATE=utf8mb4_unicode_ci;
