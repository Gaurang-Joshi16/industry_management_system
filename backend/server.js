require('dotenv').config();

const express  = require('express');
const cors     = require('cors');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const db       = require('./config/db');

const app        = express();
const PORT       = process.env.PORT       || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'ims_fallback_secret';
const JWT_EXPIRY = process.env.JWT_EXPIRES_IN || '8h';

app.use(cors());
app.use(express.json());

// ════════════════════════════════════════════════════════════════
// HEALTH
// ════════════════════════════════════════════════════════════════
app.get('/', (_req, res) =>
  res.json({ message: 'Industry Management System API', status: 'running' })
);

// ════════════════════════════════════════════════════════════════
// JWT MIDDLEWARE
// ════════════════════════════════════════════════════════════════
function verifyToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer '))
    return res.status(401).json({ error: 'Authorization token required.' });

  const token = authHeader.split(' ')[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    const msg = err.name === 'TokenExpiredError' ? 'Token expired.' : 'Invalid token.';
    return res.status(401).json({ error: msg });
  }
}

// Role guard factory
function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user?.role))
      return res.status(403).json({ error: 'Insufficient permissions.' });
    next();
  };
}

// ════════════════════════════════════════════════════════════════
// AUTH — PUBLIC ROUTES (no token needed)
// ════════════════════════════════════════════════════════════════

// POST /auth/register
app.post('/auth/register', async (req, res) => {
  const { username, password, role, emp_id } = req.body;

  if (!username?.trim() || !password || !role)
    return res.status(400).json({ error: 'username, password and role are required.' });

  if (!['manager', 'employee'].includes(role))
    return res.status(400).json({ error: "role must be 'manager' or 'employee'." });

  if (password.length < 6)
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });

  try {
    // Check duplicate
    const [exists] = await db.query(
      'SELECT user_id FROM users WHERE username = ?', [username.trim()]
    );
    if (exists.length > 0)
      return res.status(409).json({ error: 'Username already taken.' });

    // Hash password (10 salt rounds)
    const passwordHash = await bcrypt.hash(password, 10);

    const [result] = await db.query(
      'INSERT INTO users (username, password, role, emp_id) VALUES (?, ?, ?, ?)',
      [username.trim(), passwordHash, role, emp_id || null]
    );

    res.status(201).json({
      message: 'Account created successfully.',
      user_id: result.insertId,
      username: username.trim(),
      role,
    });
  } catch (err) {
    console.error('[REGISTER]', err.message);
    res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

// POST /auth/login
app.post('/auth/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username?.trim() || !password)
    return res.status(400).json({ error: 'Username and password are required.' });

  try {
    const [rows] = await db.query(
      'SELECT user_id, username, password, role, emp_id FROM users WHERE username = ?',
      [username.trim()]
    );

    if (rows.length === 0)
      return res.status(401).json({ error: 'Invalid username or password.' });

    const user = rows[0];

    // Compare password against stored hash
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res.status(401).json({ error: 'Invalid username or password.' });

    // Sign JWT
    const payload = {
      user_id:  user.user_id,
      username: user.username,
      role:     user.role,
      emp_id:   user.emp_id,
    };

    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRY });

    res.json({
      token,
      user: {
        user_id:  user.user_id,
        username: user.username,
        role:     user.role,
        emp_id:   user.emp_id,
      },
    });
  } catch (err) {
    console.error('[LOGIN]', err.message);
    res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

// GET /auth/me  — verify current token and return user info
app.get('/auth/me', verifyToken, (req, res) => {
  res.json({ user: req.user });
});

// ════════════════════════════════════════════════════════════════
// MACHINES  (protected)
// ════════════════════════════════════════════════════════════════

app.get('/machines', verifyToken, async (_req, res) => {
  try { const [r] = await db.query('SELECT * FROM machines'); res.json(r); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/machines', verifyToken, requireRole('manager'), async (req, res) => {
  const { name, desc, exp_eff, last_maintenance, location } = req.body;
  try {
    const [r] = await db.query(
      'INSERT INTO machines (name, `desc`, exp_eff, last_maintenance, location) VALUES (?,?,?,?,?)',
      [name, desc, exp_eff, last_maintenance, location]
    );
    res.json({ mac_id: r.insertId, name, desc, exp_eff, last_maintenance, location });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/machines/:id', verifyToken, requireRole('manager'), async (req, res) => {
  const { name, desc, exp_eff, last_maintenance, location } = req.body;
  try {
    await db.query(
      'UPDATE machines SET name=?, `desc`=?, exp_eff=?, last_maintenance=?, location=? WHERE mac_id=?',
      [name, desc, exp_eff, last_maintenance, location, req.params.id]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/machines/:id', verifyToken, requireRole('manager'), async (req, res) => {
  try {
    await db.query('DELETE FROM machines WHERE mac_id=?', [req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/machines/:id/maintenance', verifyToken, requireRole('manager'), async (req, res) => {
  const { last_maintenance, notes } = req.body;
  try {
    await db.query('UPDATE machines SET last_maintenance=? WHERE mac_id=?', [last_maintenance, req.params.id]);
    res.json({ success: true, notes });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════════
// PRODUCTS  (protected)
// ════════════════════════════════════════════════════════════════

app.get('/products', verifyToken, async (_req, res) => {
  try { const [r] = await db.query('SELECT * FROM products'); res.json(r); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/products', verifyToken, requireRole('manager'), async (req, res) => {
  const { prod_code, name, threshold_stock, cost_price, selling_price, stock, mac_id } = req.body;
  try {
    const [r] = await db.query(
      'INSERT INTO products (prod_code, name, threshold_stock, cost_price, selling_price, stock, mac_id) VALUES (?,?,?,?,?,?,?)',
      [prod_code, name, threshold_stock, cost_price, selling_price, stock ?? 0, mac_id ?? null]
    );
    res.json({ prod_id: r.insertId, ...req.body });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/products/:id', verifyToken, requireRole('manager'), async (req, res) => {
  const { prod_code, name, threshold_stock, cost_price, selling_price, stock, mac_id } = req.body;
  try {
    await db.query(
      'UPDATE products SET prod_code=?, name=?, threshold_stock=?, cost_price=?, selling_price=?, stock=?, mac_id=? WHERE prod_id=?',
      [prod_code, name, threshold_stock, cost_price, selling_price, stock, mac_id, req.params.id]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/products/:id', verifyToken, requireRole('manager'), async (req, res) => {
  try {
    await db.query('DELETE FROM products WHERE prod_id=?', [req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════════
// ORDERS  (protected)
// ════════════════════════════════════════════════════════════════

app.get('/orders', verifyToken, async (_req, res) => {
  try {
    const [r] = await db.query('SELECT * FROM orders ORDER BY generated_on DESC');
    res.json(r);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/orders', verifyToken, requireRole('manager'), async (req, res) => {
  const { order_code, prod_code, qty, status, payment_mode, payment_status } = req.body;
  try {
    const [r] = await db.query(
      'INSERT INTO orders (order_code, prod_code, qty, status, payment_mode, payment_status, generated_on) VALUES (?,?,?,?,?,?,NOW())',
      [order_code, prod_code, qty, status ?? 'Pending', payment_mode, payment_status ?? 'Unpaid']
    );
    res.json({ order_id: r.insertId, ...req.body });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/orders/:id', verifyToken, requireRole('manager'), async (req, res) => {
  const { status, payment_status } = req.body;
  try {
    await db.query(
      'UPDATE orders SET status=?, payment_status=? WHERE order_id=?',
      [status, payment_status, req.params.id]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════════
// EMPLOYEES  (protected)
// ════════════════════════════════════════════════════════════════

app.get('/employees', verifyToken, async (_req, res) => {
  try { const [r] = await db.query('SELECT * FROM employee'); res.json(r); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/employees', verifyToken, requireRole('manager'), async (req, res) => {
  const { first_name, middle_name, last_name, mob_no, address, role, skills, paygrade } = req.body;
  try {
    const [r] = await db.query(
      'INSERT INTO employee (first_name, middle_name, last_name, mob_no, address, role, skills, paygrade, joined_in) VALUES (?,?,?,?,?,?,?,?,NOW())',
      [first_name, middle_name, last_name, mob_no, address, role, skills, paygrade]
    );
    res.json({ emp_id: r.insertId, ...req.body });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/employees/:id', verifyToken, requireRole('manager'), async (req, res) => {
  const { first_name, middle_name, last_name, mob_no, address, role, skills, paygrade } = req.body;
  try {
    await db.query(
      'UPDATE employee SET first_name=?, middle_name=?, last_name=?, mob_no=?, address=?, role=?, skills=?, paygrade=? WHERE emp_id=?',
      [first_name, middle_name, last_name, mob_no, address, role, skills, paygrade, req.params.id]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════════
// TASKS  (protected)
// ════════════════════════════════════════════════════════════════

app.get('/tasks', verifyToken, async (_req, res) => {
  try {
    const [r] = await db.query(`
      SELECT t.*,
             p.name  AS product_name,
             CONCAT(e.first_name, ' ', e.last_name) AS employee_name,
             m.name  AS machine_name
      FROM   tasks t
      LEFT JOIN products p ON t.prod_id = p.prod_id
      LEFT JOIN employee e ON t.emp_id  = e.emp_id
      LEFT JOIN machines m ON t.mac_id  = m.mac_id
      ORDER BY t.datetime DESC
    `);
    res.json(r);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Employee sees only their own tasks
app.get('/tasks/employee/:emp_id', verifyToken, async (req, res) => {
  // Employees can only access their own tasks
  const { emp_id } = req.params;
  if (req.user.role === 'employee' && String(req.user.emp_id) !== String(emp_id))
    return res.status(403).json({ error: 'Access denied.' });

  try {
    const [r] = await db.query(`
      SELECT t.*,
             p.name AS product_name,
             m.name AS machine_name
      FROM   tasks t
      LEFT JOIN products p ON t.prod_id = p.prod_id
      LEFT JOIN machines m ON t.mac_id  = m.mac_id
      WHERE  t.emp_id = ?
      ORDER BY t.datetime DESC
    `, [emp_id]);
    res.json(r);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/tasks', verifyToken, requireRole('manager'), async (req, res) => {
  const { status, qty, desc, prod_id, emp_id, mac_id } = req.body;
  try {
    const [r] = await db.query(
      'INSERT INTO tasks (status, qty, `desc`, prod_id, emp_id, mac_id, datetime) VALUES (?,?,?,?,?,?,NOW())',
      [status ?? 'Pending', qty, desc, prod_id, emp_id, mac_id]
    );
    res.json({ task_id: r.insertId, ...req.body });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/tasks/:id', verifyToken, requireRole('manager'), async (req, res) => {
  const { status, qty, desc, prod_id, emp_id, mac_id } = req.body;
  try {
    await db.query(
      'UPDATE tasks SET status=?, qty=?, `desc`=?, prod_id=?, emp_id=?, mac_id=? WHERE task_id=?',
      [status, qty, desc, prod_id, emp_id, mac_id, req.params.id]
    );
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Employees update only their own task's status + qty
app.patch('/tasks/:id/progress', verifyToken, async (req, res) => {
  const { status, qty } = req.body;
  try {
    // If employee, verify task belongs to them
    if (req.user.role === 'employee') {
      const [rows] = await db.query('SELECT emp_id FROM tasks WHERE task_id=?', [req.params.id]);
      if (!rows.length || String(rows[0].emp_id) !== String(req.user.emp_id))
        return res.status(403).json({ error: 'Access denied.' });
    }
    await db.query('UPDATE tasks SET status=?, qty=? WHERE task_id=?', [status, qty, req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/tasks/:id', verifyToken, requireRole('manager'), async (req, res) => {
  try {
    await db.query('DELETE FROM tasks WHERE task_id=?', [req.params.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════════
// START SERVER
// ════════════════════════════════════════════════════════════════
app.listen(PORT, () => {
  console.log(`✅  Backend running on http://localhost:${PORT}`);
  console.log(`🔐  JWT auth enabled | Expiry: ${JWT_EXPIRY}`);
});
