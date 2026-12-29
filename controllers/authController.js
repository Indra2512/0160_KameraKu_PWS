const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('../config/database'); // sesuaikan export pool/pg kamu

function signAccessToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: '1d' }
  );
}

async function register(req, res) {
  try {
    const { nama, email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email dan password wajib diisi' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    // Role selalu dikunci ke penyewa saat daftar publik agar tidak bisa eskalasi jadi admin
    const role = 'penyewa';

    const { rows } = await pool.query(
      `INSERT INTO users (nama, email, password_hash, role)
       VALUES ($1, $2, $3, $4)
       RETURNING id, nama, email, role`,
      [nama || 'Penyewa', email.toLowerCase().trim(), passwordHash, role]
    );

    const user = rows[0];
    const token = signAccessToken(user);

    return res.status(201).json({
      success: true,
      message: 'Registrasi berhasil',
      token,
      user,
    });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ success: false, message: 'Email sudah terdaftar' });
    }
    return res.status(500).json({ success: false, message: 'Gagal registrasi' });
  }
}

async function login(req, res) {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email dan password wajib diisi' });
    }

    const { rows } = await pool.query(
      `SELECT id, nama, email, password_hash, role
       FROM users
       WHERE email = $1
       LIMIT 1`,
      [email.toLowerCase().trim()]
    );

    const user = rows[0];
    if (!user) {
      return res.status(401).json({ success: false, message: 'Email atau password salah' });
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: 'Email atau password salah' });
    }

    const token = signAccessToken(user);

    return res.json({
      success: true,
      message: 'Login berhasil',
      token,
      user: {
        id: user.id,
        nama: user.nama,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Gagal memproses login' });
  }
}

module.exports = { register, login };