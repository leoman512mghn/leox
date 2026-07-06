const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const SECRET = process.env.JWT_SECRET || 'change-this-secret-in-production';
const PROFILE_PATH = path.join(process.cwd(), 'data', 'profile.json');
const TMP_PROFILE_PATH = '/tmp/data/profile.json';

function readProfile() {
  try {
    if (fs.existsSync(TMP_PROFILE_PATH)) {
      return JSON.parse(fs.readFileSync(TMP_PROFILE_PATH, 'utf-8'));
    }
    if (fs.existsSync(PROFILE_PATH)) {
      return JSON.parse(fs.readFileSync(PROFILE_PATH, 'utf-8'));
    }
  } catch (e) {
    console.error('Error reading profile:', e);
  }
  return { name: 'Your Name', headline: '', bio: '', avatar: '', location: '', website: '', github: '', twitter: '', linkedin: '', skills: [] };
}

function writeProfile(data) {
  try {
    const dir = path.dirname(TMP_PROFILE_PATH);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(TMP_PROFILE_PATH, JSON.stringify(data, null, 2));
    fs.writeFileSync(PROFILE_PATH, JSON.stringify(data, null, 2));
  } catch (e) {
    console.error('Error writing profile:', e);
  }
}

function verifyToken(req) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  try {
    return jwt.verify(header.split(' ')[1], SECRET);
  } catch {
    return null;
  }
}

const allowed = ['name', 'headline', 'bio', 'avatar', 'location', 'website', 'github', 'twitter', 'linkedin', 'skills', 'verified'];

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, PUT, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') return res.status(200).end();

  if (req.method === 'GET') {
    const profile = readProfile();
    return res.json(profile);
  }

  if (req.method === 'PUT') {
    const user = verifyToken(req);
    if (!user) return res.status(401).json({ error: 'Unauthorized' });

    try {
      const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
      const profile = readProfile();
      const filtered = {};
      for (const key of allowed) {
        if (body[key] !== undefined) filtered[key] = body[key];
      }
      const updated = { ...profile, ...filtered, updatedAt: new Date().toISOString() };
      writeProfile(updated);
      return res.json(updated);
    } catch (e) {
      return res.status(500).json({ error: 'Failed to update profile' });
    }
  }

  return res.status(405).json({ error: 'Method not allowed' });
};
