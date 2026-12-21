-- PostgreSQL Schema for Multi-Tenant Student Management System
-- Tables: tenants, roles, users, students, sessions_tokens

CREATE TABLE IF NOT EXISTS tenants (
    id SERIAL PRIMARY KEY,
    college_name VARCHAR(150) NOT NULL UNIQUE,
    code VARCHAR(20) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(80) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS students (
    id SERIAL PRIMARY KEY,
    user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    assigned_teacher_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    roll_number VARCHAR(40) NOT NULL,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(255) NOT NULL,
    department VARCHAR(100) NOT NULL,
    year INTEGER NOT NULL DEFAULT 1,
    gpa DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    phone VARCHAR(30) NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_students_tenant_roll UNIQUE (tenant_id, roll_number)
);

CREATE TABLE IF NOT EXISTS sessions_tokens (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    token_jti VARCHAR(128) NOT NULL UNIQUE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_users_tenant_id ON users(tenant_id);
CREATE INDEX IF NOT EXISTS ix_students_tenant_id ON students(tenant_id);
CREATE INDEX IF NOT EXISTS ix_students_assigned_teacher_id ON students(assigned_teacher_id);
CREATE INDEX IF NOT EXISTS ix_sessions_tokens_jti ON sessions_tokens(token_jti);

INSERT INTO tenants (id, college_name, code) VALUES
    (1, 'ABC College', 'ABC'),
    (2, 'XYZ College', 'XYZ'),
    (3, 'PQR College', 'PQR')
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('tenants', 'id'), COALESCE((SELECT MAX(id) FROM tenants), 1));

INSERT INTO roles (id, name, description) VALUES
    (1, 'Admin', 'College administrator with full tenant student, user, and organization management'),
    (2, 'Teacher', 'Teaching staff able to view tenant students and update assigned student records'),
    (3, 'Student', 'Student able to view their own academic record')
ON CONFLICT (id) DO NOTHING;

SELECT setval(pg_get_serial_sequence('roles', 'id'), COALESCE((SELECT MAX(id) FROM roles), 1));
