require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const cors = require('cors');
const db = require('./database');

const app = express();
app.use(express.json());
app.use(cors());

const JWT_SECRET = process.env.JWT_SECRET;

// Middleware to verify JWT
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access denied' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
};

// --- AUTH ROUTES ---

app.post('/api/register', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Missing fields' });

    const hash = bcrypt.hashSync(password, 10);
    try {
        const stmt = db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)');
        stmt.run(username, hash);
        res.status(201).json({ message: 'User registered' });
    } catch (e) {
        res.status(400).json({ error: 'Username already exists' });
    }
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

    if (!user || !bcrypt.compareSync(password, user.password_hash)) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    if (user.two_factor_enabled) {
        return res.json({ require2FA: true, userId: user.id, username: user.username });
    }

    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '1h' });
    res.json({ token, username: user.username, id: user.id });
});

// --- 2FA ROUTES ---

app.post('/api/2fa/setup', authenticateToken, async (req, res) => {
    const secret = speakeasy.generateSecret({ name: `NumberGuessing:${req.user.username}` });
    const qrCodeUrl = await qrcode.toDataURL(secret.otpauth_url);
    
    // Store secret temporarily or update user
    db.prepare('UPDATE users SET two_factor_secret = ? WHERE id = ?').run(secret.base32, req.user.id);
    
    res.json({ secret: secret.base32, qrCode: qrCodeUrl });
});

app.post('/api/2fa/verify', authenticateToken, (req, res) => {
    const { token } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    
    const verified = speakeasy.totp.verify({
        secret: user.two_factor_secret,
        encoding: 'base32',
        token
    });

    if (verified) {
        db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(req.user.id);
        res.json({ success: true });
    } else {
        res.status(400).json({ error: 'Invalid token' });
    }
});

app.post('/api/2fa/login', (req, res) => {
    const { userId, token } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);

    const verified = speakeasy.totp.verify({
        secret: user.two_factor_secret,
        encoding: 'base32',
        token
    });

    if (verified) {
        const jwtToken = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ token: jwtToken, username: user.username, id: user.id });
    } else {
        res.status(400).json({ error: 'Invalid token' });
    }
});

// --- GAME ROUTES ---

app.post('/api/score', authenticateToken, (req, res) => {
    const { score, difficulty } = req.body;
    db.prepare('INSERT INTO scores (user_id, score, difficulty) VALUES (?, ?, ?)').run(req.user.id, score, difficulty);
    res.json({ success: true });
});

app.get('/api/leaderboard', (req, res) => {
    const difficulty = req.query.difficulty || 'easy';
    const scores = db.prepare(`
        SELECT u.username, s.score, s.timestamp 
        FROM scores s 
        JOIN users u ON s.user_id = u.id 
        WHERE s.difficulty = ? 
        ORDER BY s.score ASC, s.timestamp DESC 
        LIMIT 10
    `).all(difficulty);
    res.json(scores);
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
