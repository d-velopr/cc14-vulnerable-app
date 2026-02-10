const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cookieParser = require('cookie-parser');
const https = require('https');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5001;

// VULN: A02:2025 - Security Misconfiguration
// Disable ETag generation to prevent If-None-Match headers
app.set('etag', false);
app.use((req, res, next) => {
  res.setHeader('X-Powered-By', 'Express 4.18');           // leaks tech stack
  res.setHeader('Server', 'ClaimManager/1.0');             // extra info leak
  next();
});

// VULN: A03:2025 Software Supply Chain Failures
// Using known vulnerable version: jsonwebtoken@8.5.1 (has CVEs)

// Database setup
const dbPath = process.env.DB_PATH || path.join(__dirname, '../database/claim_manager.db');
// Ensure database directory exists
const dbDir = path.dirname(dbPath);
if (!fs.existsSync(dbDir)) {
  fs.mkdirSync(dbDir, { recursive: true });
}
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Error opening database:', err.message);
    console.error('Database path:', dbPath);
  } else {
    console.log('Connected to SQLite database at:', dbPath);
  }
});

// VULN: A04:2025 Cryptographic Failures
// VULN: A07:2025 Authentication Failures
// VULN: A08:2025 Software and Data Integrity Failures
// Weak static secret, no rotation, short expiration possible, weak password check
const JWT_SECRET = 'insecure-workshop-secret-key';

// VULN: A08:2025 - No JWT algorithm enforcement
const vulnerableJwtVerify = (token, secret) => {
  try {
    // VULNERABLE: Doesn't verify the algorithm used to sign the token
    // Attackers can forge tokens with alg: "none"
    return jwt.verify(token, secret);
  } catch (error) {
    throw error;
  }
};

// Middleware
app.use(cors({
  origin: true, // Allow all origins for development
  credentials: true // Allow cookies
}));
// Support both JSON and form-encoded requests (CSRF demonstration)
app.use(express.json()); // Parse JSON
app.use(express.urlencoded({ extended: true })); // Parse form-encoded
app.use(cookieParser());

// VULN: A02:2025 - No caching headers are actually good here, but verbose error handling below leaks info
// Disable caching for workshop demo (prevents 304 Not Modified responses)
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  next();
});

// Authentication middleware (intentionally weak for workshop)
const authenticateToken = (req, res, next) => {
  const token = req.cookies.authToken;
  
  if (!token) {
    return res.status(401).json({ error: 'Access denied. No token provided.' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    res.status(401).json({ error: 'Invalid token.' });
  }
};

// VULN: A01:2025 Broken Access Control
// Admin check middleware (intentionally broken for workshop)
const requireAdmin = (req, res, next) => {
  // This allows any authenticated user to access admin functions
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  next();
};

// Basic route
app.get('/', (req, res) => {
  res.json({ 
    message: 'Claim Manager API is running!',
    version: '1.0.0',
    endpoints: {
      health: '/health',
      api: '/api/*'
    }
  });
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    timestamp: new Date().toISOString(),
    database: 'SQLite',
    uptime: process.uptime(),
    // VULN: A08:2025 - Integrity check demo
    integrity_checks: {
      jwt_algorithm_enforcement: false,
      dependency_vulnerability_scanning: false,
      file_checksums: false
    }
  });
});

// API routes
app.get('/api/test', (req, res) => {
  res.json({ message: 'API is working correctly!' });
});

// Authentication endpoints (with vulnerabilities)
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (err) {
      return res.status(500).json({ error: 'Database error' });
    }
    
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // VULN: A07:2025 Authentication Failures — still plain text compare
    // In a real world app, you'd use bcrypt.compare(password, user.password_hash)
    if (password !== 'password123') {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { 
        id: user.id, 
        username: user.username, 
        role: user.role 
      },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    // VULNERABLE: Cookie without HttpOnly flag for XSS exploitation
    // VULNERABLE: SameSite=None for CSRF exploitation (requires HTTPS)
    const useHttps = fs.existsSync(path.join(__dirname, 'certs/server.crt'));
    res.cookie('authToken', token, {
      httpOnly: false, // VULNERABLE: Should be true
      secure: useHttps,   // Required for SameSite=None, false for HTTP
      sameSite: useHttps ? 'none' : 'lax', // VULNERABLE: Allows CSRF attacks
      maxAge: 24 * 60 * 60 * 1000 // 24 hours
    });

    res.json({ 
      message: 'Login successful',
      user: { id: user.id, username: user.username, role: user.role }
    });
  });
});

// VULN: A08:2025 - Demo endpoint for JWT algorithm attack
app.post('/api/demo/jwt-alg-none', (req, res) => {
  // * Show how alg:none attack works
  res.json({
    workshop_note: 'JWT Algorithm None Attack Demo',
    vulnerability: 'A08:2025 Software and Data Integrity Failures',
    description: 'This API uses jsonwebtoken without algorithm enforcement',
    attack_scenario: 'Attackers can create tokens with alg:"none" and bypass signature verification',
    mitigation: 'Always specify algorithms: jwt.verify(token, secret, { algorithms: [\"HS256\"] })'
  });
});

// VULN: A05:2025 Injection (made worse on purpose)
// Raw concatenation instead of parameterized query
app.get('/api/search', authenticateToken, (req, res) => {
  const term = req.query.q || '';
  // VULN: classic SQL injection — *DO NOT DO THIS*
  const sql = `SELECT * FROM claims WHERE title LIKE '%${term}%' OR description LIKE '%${term}%'`;
  db.all(sql, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/api/logout', (req, res) => {
  res.clearCookie('authToken');
  res.json({ message: 'Logged out successfully' });
});

app.get('/api/me', authenticateToken, (req, res) => {
  res.json({ user: req.user });
});

// Claims endpoints with vulnerabilities
app.get('/api/claims', authenticateToken, (req, res) => {
  // Show user's own claims and shared claims
  const query = `
    SELECT c.*, u.username as owner_name 
    FROM claims c 
    LEFT JOIN users u ON c.user_id = u.id 
    WHERE c.user_id = ? OR c.category = 'shared'
    ORDER BY c.created_at DESC
  `;
  
  db.all(query, [req.user.id], (err, rows) => {
    if (err) {
      res.status(500).json({ error: err.message });
      return;
    }
    res.json(rows);
  });
});1

// // VULN: A01:2025 - Broken Access Control (allows any user to see any claim - IDOR)
app.get('/api/claims/:id', authenticateToken, (req, res) => {
  const claimId = req.params.id;
  
  // This allows any authenticated user to see any claim
  db.get('SELECT c.*, u.username as owner_name FROM claims c LEFT JOIN users u ON c.user_id = u.id WHERE c.id = ?', [claimId], (err, row) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    
    if (!row) {
      return res.status(404).json({ error: 'Claim not found' });
    }
    
    res.json(row);
  });
});

// VULNERABLE: No CSRF protection - allows CSRF attacks
app.post('/api/claims', authenticateToken, (req, res) => {
  const { title, description, amount, category } = req.body;
  
  if (!title || !amount) {
    return res.status(400).json({ error: 'Title and amount are required' });
  }

  const query = 'INSERT INTO claims (user_id, title, description, amount, category) VALUES (?, ?, ?, ?, ?)';
  db.run(query, [req.user.id, title, description, amount, category || 'Other'], function(err) {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    
    res.json({ 
      message: 'Claim created successfully',
      id: this.lastID 
    });
  });
});

// VULN: A05:2025 Injection + Stored XSS (allows malicious scripts in claim descriptions)
// description can contain <script>alert(1)</script>
app.put('/api/claims/:id', authenticateToken, (req, res) => {
  const claimId = req.params.id;
  const { title, description, amount, category } = req.body;
  
  // BROKEN: No input sanitization - allows XSS
  const query = 'UPDATE claims SET title = ?, description = ?, amount = ?, category = ? WHERE id = ? AND user_id = ?';
  db.run(query, [title, description, amount, category, claimId, req.user.id], function(err) {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    
    if (this.changes === 0) {
      return res.status(404).json({ error: 'Claim not found or not owned by user' });
    }
    
    res.json({ message: 'Claim updated successfully' });
  });
});

// VULN: A10:2025 Mishandling of Exceptional Conditions
// Leaks stack traces / DB paths / versions in errors
app.use((err, req, res, next) => {
  console.error(err.stack); // logs full stack
  res.status(500).json({
    error: 'Internal Server Error',
    details: err.message,          // leaks info
    stack: process.env.NODE_ENV === 'development' ? err.stack : undefined
  });
});

// VULN: A09:2025 Security Logging & Monitoring Failures
// No alert-worthy events (failed logins, privilege escalation attempts, etc.)

// Admin endpoints with broken authorization
app.get('/api/admin/users', authenticateToken, requireAdmin, (req, res) => {
  // requireAdmin BROKEN : Accessible to any authenticated user
  db.all('SELECT id, username, email, role, created_at FROM users', [], (err, rows) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json(rows);
  });
});

app.get('/api/admin/all-claims', authenticateToken, requireAdmin, (req, res) => {
  // requireAdmin BROKEN : Accessible to any authenticated user
  const query = 'SELECT c.*, u.username as owner_name FROM claims c LEFT JOIN users u ON c.user_id = u.id ORDER BY c.created_at DESC';
  db.all(query, [], (err, rows) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json(rows);
  });
});

// VULNERABLE: Admin can delete any claim without proper auth check
app.delete('/api/admin/claims/:id', authenticateToken, requireAdmin, (req, res) => {
  const claimId = req.params.id;
  
  db.run('DELETE FROM claims WHERE id = ?', [claimId], function(err) {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    
    if (this.changes === 0) {
      return res.status(404).json({ error: 'Claim not found' });
    }
    
    res.json({ message: 'Claim deleted successfully' });
  });
});

/*
// VULN: A03:2025 Software Supply Chain Failures
// Would live in package.json + node_modules
// e.g. old vulnerable version: "jsonwebtoken": "8.5.1" (known vulns)
// or compromised dependency via typo-squatting / malware in transitive deps

// VULN: A08:2025 Software and Data Integrity Failures
// No signature verification on JWT (alg:none possible if misconfigured lib)
// No checksum on uploaded files (if you add file upload later)
// No integrity check on auto-updates / CI artifacts
*/

// Graceful shutdown
process.on('SIGINT', () => {
  db.close((err) => {
    if (err) {
      console.error(err.message);
    }
    console.log('Database connection closed.');
    process.exit(0);
  });
});

// Check if SSL certificates exist and start HTTPS or HTTP server
const certPath = path.join(__dirname, 'certs/server.crt');
const keyPath = path.join(__dirname, 'certs/server.key');

if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
  // HTTPS mode
  const options = {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath)
  };
  
  https.createServer(options, app).listen(PORT, '0.0.0.0', () => {
    console.log(`Claim Manager HTTPS backend server running on port ${PORT}`);
    console.log(`Access via: https://localhost:${PORT}`);
    console.log(`⚠️  Using self-signed certificate - browser will show security warning`);
  });
} else {
  // HTTP mode
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Claim Manager HTTP backend server running on port ${PORT}`);
    console.log(`Access via: http://localhost:${PORT}`);
    console.log(`ℹ️  To enable HTTPS, run: cd backend && ./generate-cert.sh`);
  });
}
