/**
 * Seed script — creates default users with bcrypt-hashed passwords.
 *
 * Usage:
 *   node backend/scripts/seed_users.js
 *
 * Default accounts created:
 *   Manager : admin / Admin@123
 *   Employee: emp1  / Emp@1234  (linked to emp001)
 */

require('dotenv').config({ path: require('path').join(__dirname, '..', '.env') });

const bcrypt = require('bcryptjs');
const db     = require('../config/db');

const USERS = [
  { username: 'admin',  password: 'Admin@123', role: 'manager',  emp_id: null },
  { username: 'emp1',   password: 'Emp@1234',  role: 'employee', emp_id: null },
  { username: 'emp2',   password: 'Emp@1234',  role: 'employee', emp_id: null },
];

async function seed() {
  console.log('🌱  Seeding users table...\n');
  for (const u of USERS) {
    try {
      // Check if user exists already
      const [exists] = await db.query('SELECT user_id FROM users WHERE username = ?', [u.username]);
      if (exists.length > 0) {
        console.log(`⏭   Skipped  "${u.username}" — already exists`);
        continue;
      }

      const hash = await bcrypt.hash(u.password, 10);
      await db.query(
        'INSERT INTO users (username, password, role, emp_id) VALUES (?, ?, ?, ?)',
        [u.username, hash, u.role, u.emp_id]
      );
      console.log(`✅   Created  "${u.username}" (${u.role}) — password: ${u.password}`);
    } catch (err) {
      console.error(`❌   Failed   "${u.username}": ${err.message}`);
    }
  }

  console.log('\n✔  Done. You can now log in with the credentials above.');
  process.exit(0);
}

seed().catch(err => {
  console.error('Seed failed:', err.message);
  process.exit(1);
});
