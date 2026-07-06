const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const SECRET = process.env.JWT_SECRET || 'change-this-secret-in-production';
const USERS_PATH = path.join(process.cwd(), 'data', 'users.json');
const TMP_USERS_PATH = '/tmp/data/users.json';

function readUsers() {
  try {
    if (fs.existsSync(TMP_USERS_PATH)) {
      return JSON.parse(fs.readFileSync(TMP_USERS_PATH, 'utf-8'));
    }
    if (fs.existsSync(USERS_PATH)) {
      return JSON.parse(fs.readFileSync(USERS_PATH, 'utf-8'));
    }
  } catch (e) {
    console.error('Error reading users:', e);
  }
  return [];
}

function writeUsers(users) {
  try {
    const dir = path.dirname(TMP_USERS_PATH);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(TMP_USERS_PATH, JSON.stringify(users, null, 2));
    fs.writeFileSync(USERS_PATH, JSON.stringify(users, null, 2));
  } catch (e) {
    console.error('Error writing users:', e);
  }
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
    const { action, name, email, password } = body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const users = readUsers();

    if (action === 'register') {
      if (!name) return res.status(400).json({ error: 'Name is required' });
      if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
      if (users.find(u => u.email === email)) return res.status(409).json({ error: 'Email already registered' });

      const hash = bcrypt.hashSync(password, 10);
      const user = { id: Date.now().toString(), name, email, password: hash, createdAt: new Date().toISOString() };
      users.push(user);
      writeUsers(users);

      const token = jwt.sign({ id: user.id, email: user.email }, SECRET, { expiresIn: '30d' });
      return res.status(201).json({ token, user: { id: user.id, name: user.name, email: user.email } });
    }

    if (action === 'login') {
      const user = users.find(u => u.email === email);
      if (!user || !bcrypt.compareSync(password, user.password)) {
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      const token = jwt.sign({ id: user.id, email: user.email }, SECRET, { expiresIn: '30d' });
      return res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
    }

    return res.status(400).json({ error: 'Invalid action. Use "login" or "register"' });
  } catch (e) {
    return res.status(500).json({ error: 'Server error' });
  }
};
