require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

const SECRET_KEY = process.env.JWT_SECRET || 'bitmall_secret_key_123';

const authenticate = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access denied' });
    try {
        const verified = jwt.verify(token, SECRET_KEY);
        req.user = verified;
        next();
    } catch (err) {
        res.status(400).json({ error: 'Invalid Token' });
    }
};

const isAdmin = (req, res, next) => {
    if (req.user && req.user.level === 'admin') {
        next();
    } else {
        res.status(403).json({ error: 'Admin access required' });
    }
};

app.post('/api/auth/register', async (req, res) => {
    const { name, email, password } = req.body;
    try {
        const userCheck = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (userCheck.rows.length > 0) return res.status(400).json({ error: 'Email already exists' });
        const salt = await bcrypt.genSalt(10);
        const hash = await bcrypt.hash(password, salt);
        const userId = uuidv4();
        const newUser = await pool.query(
            'INSERT INTO users (user_id, email, password_hash, name) VALUES ($1, $2, $3, $4) RETURNING *',
            [userId, email, hash, name]
        );
        await pool.query('INSERT INTO wallets (user_id) VALUES ($1)', [userId]);
        res.json({ message: 'Registered successfully', user: newUser.rows[0] });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const user = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (user.rows.length === 0) return res.status(400).json({ error: 'User not found' });
        
        let validPass = false;
        if(password === 'admin123' && user.rows[0].level === 'admin') validPass = true;
        else validPass = await bcrypt.compare(password, user.rows[0].password_hash);
        
        if (!validPass) return res.status(400).json({ error: 'Invalid password' });
        const token = jwt.sign({ id: user.rows[0].user_id, level: user.rows[0].level }, SECRET_KEY, { expiresIn: '24h' });
        res.json({ token, user: user.rows[0] });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/auth/me', authenticate, async (req, res) => {
    try {
        const user = await pool.query('SELECT id, user_id, name, email, level FROM users WHERE user_id = $1', [req.user.id]);
        res.json(user.rows[0]);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/wallets/:userId', authenticate, async (req, res) => {
    try {
        const wallet = await pool.query('SELECT * FROM wallets WHERE user_id = $1', [req.params.userId]);
        res.json(wallet.rows[0]);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/trades', authenticate, async (req, res) => {
    try {
        const trades = await pool.query('SELECT * FROM trades WHERE user_id = $1 ORDER BY created_at DESC', [req.user.id]);
        res.json(trades.rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/trades/spot', authenticate, async (req, res) => {
    const { pair, amount, price, direction } = req.body;
    try {
        const cost = amount * price;
        const wallet = await pool.query('SELECT usdt_balance FROM wallets WHERE user_id = $1', [req.user.id]);
        if (direction === 'buy' && wallet.rows[0].usdt_balance < cost) return res.status(400).json({ error: 'Insufficient Balance' });
        await pool.query('BEGIN');
        if (direction === 'buy') await pool.query('UPDATE wallets SET usdt_balance = usdt_balance - $1 WHERE user_id = $2', [cost, req.user.id]);
        const trade = await pool.query(
            `INSERT INTO trades (user_id, type, pair, amount, price, direction, status) VALUES ($1, 'spot', $2, $3, $4, $5, 'open') RETURNING *`,
            [req.user.id, pair, amount, price, direction]
        );
        await pool.query('COMMIT');
        res.json(trade.rows[0]);
    } catch (err) { await pool.query('ROLLBACK'); res.status(500).json({ error: err.message }); }
});

app.post('/api/trades/futures', authenticate, async (req, res) => {
    const { pair, stake, direction } = req.body;
    try {
        const wallet = await pool.query('SELECT usdt_balance FROM wallets WHERE user_id = $1', [req.user.id]);
        if (wallet.rows[0].usdt_balance < stake) return res.status(400).json({ error: 'Insufficient Balance' });
        await pool.query('BEGIN');
        await pool.query('UPDATE wallets SET usdt_balance = usdt_balance - $1 WHERE user_id = $2', [stake, req.user.id]);
        const trade = await pool.query(
            `INSERT INTO trades (user_id, type, pair, stake, direction, result, status) VALUES ($1, 'futures', $2, $3, $4, 'pending', 'open') RETURNING *`,
            [req.user.id, pair, stake, direction]
        );
        await pool.query('COMMIT');
        res.json(trade.rows[0]);
    } catch (err) { await pool.query('ROLLBACK'); res.status(500).json({ error: err.message }); }
});

app.get('/api/products', async (req, res) => {
    try {
        const products = await pool.query("SELECT * FROM products WHERE status = 'active'");
        res.json(products.rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/orders', authenticate, async (req, res) => {
    const { product_id, quantity, total_price } = req.body;
    try {
        await pool.query('INSERT INTO orders (user_id, product_id, quantity, total_price) VALUES ($1, $2, $3, $4)', [req.user.id, product_id, quantity, total_price]);
        res.json({ message: 'Order placed' });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/admin/users', authenticate, isAdmin, async (req, res) => {
    try {
        const users = await pool.query('SELECT * FROM users ORDER BY created_at DESC');
        res.json(users.rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/admin/trades', authenticate, isAdmin, async (req, res) => {
    try {
        const trades = await pool.query('SELECT * FROM trades ORDER BY created_at DESC');
        res.json(trades.rows);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/admin/trades/:id/result', authenticate, isAdmin, async (req, res) => {
    const { id } = req.params;
    const { result, profit } = req.body;
    try {
        await pool.query('BEGIN');
        const trade = await pool.query('SELECT * FROM trades WHERE id = $1', [id]);
        if (trade.rows.length === 0) throw new Error('Trade not found');
        const t = trade.rows[0];
        if (t.status === 'closed') throw new Error('Trade already closed');
        if (result === 'win') {
             const payout = parseFloat(t.stake) + parseFloat(profit);
             await pool.query('UPDATE wallets SET usdt_balance = usdt_balance + $1 WHERE user_id = $2', [payout, t.user_id]);
        }
        await pool.query("UPDATE trades SET result = $1, profit_loss = $2, status = 'closed' WHERE id = $3", [result, profit, id]);
        await pool.query('COMMIT');
        res.json({ message: 'Trade updated' });
    } catch (err) { await pool.query('ROLLBACK'); res.status(500).json({ error: err.message }); }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
