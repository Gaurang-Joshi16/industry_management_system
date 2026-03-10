# 🔐 Auth System — Quick Start Guide

## Step 1: Ensure MySQL table exists
```sql
-- Run in factory_db:
CREATE TABLE IF NOT EXISTS users (
  user_id    INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username   VARCHAR(100) NOT NULL UNIQUE,
  password   VARCHAR(255) NOT NULL,
  role       ENUM('manager','employee') NOT NULL DEFAULT 'employee',
  emp_id     INT          NULL,
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

## Step 2: Seed default accounts
```bash
cd backend
node scripts/seed_users.js
```
This creates:
| Username | Password   | Role     |
|----------|------------|----------|
| admin    | Admin@123  | manager  |
| emp1     | Emp@1234   | employee |
| emp2     | Emp@1234   | employee |

## Step 3: Start the app
```bash
# From project root:
npm start
# Or separately:
cd backend && node server.js      # Port 5000
cd frontend && npm start          # Port 3000
```

## Step 4: Login
Open http://localhost:3000 → Sign in with any seeded account

---

## Register new users
**Via UI:** Click "Register here" on the login page  
**Via API:**
```bash
curl -X POST http://localhost:5000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"newuser","password":"MyPass@123","role":"employee"}'
```

---

## How it works
```
Login → bcrypt.compare(password, hash) → JWT signed → stored in localStorage
Every API call → Authorization: Bearer <token> header (auto via axios interceptor)
Token expires after 8h → redirected to /login automatically
```
