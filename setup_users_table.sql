-- ══════════════════════════════════════════════════════════
-- Industry Management System — Users Table Setup
-- ══════════════════════════════════════════════════════════
-- Run this SQL in your factory_db database.
-- IMPORTANT: Do NOT manually insert plain-text passwords.
--            Use the /auth/register API or the seed script.
-- ══════════════════════════════════════════════════════════

USE factory_db;

CREATE TABLE IF NOT EXISTS users (
  user_id    INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username   VARCHAR(100) NOT NULL UNIQUE,
  password   VARCHAR(255) NOT NULL COMMENT 'bcrypt hashed — never plain text',
  role       ENUM('manager','employee') NOT NULL DEFAULT 'employee',
  emp_id     VARCHAR(50)  NULL       COMMENT 'Links to employee.emp_id',
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_username (username),
  INDEX idx_role     (role)
);

-- ══════════════════════════════════════════════════════════
-- To create users, use ONE of these methods:
--
-- METHOD 1 (Recommended): Use the register API
--   POST http://localhost:5000/auth/register
--   Body: { "username": "admin", "password": "Admin@123", "role": "manager" }
--
-- METHOD 2: Run the seed script
--   node backend/scripts/seed_users.js
--
-- DO NOT manually insert passwords into this table.
-- bcrypt hashes look like: $2b$10$...
-- ══════════════════════════════════════════════════════════
