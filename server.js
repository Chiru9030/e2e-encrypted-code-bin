const express = require('express');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Database mock (In-memory)
const binStore = {};

// The server ONLY receives the ciphertext and IV. It never receives the AES key.
app.post('/api/bins', (req, res) => {
    const { id, ciphertext, iv } = req.body;
    if (!id || !ciphertext || !iv) return res.status(400).json({ error: 'Invalid payload' });

    binStore[id] = { ciphertext, iv, createdAt: new Date() };
    res.json({ success: true, url: `/#${id}` });
});

app.get('/api/bins/:id', (req, res) => {
    const bin = binStore[req.params.id];
    if (!bin) return res.status(404).json({ error: 'Bin not found or expired' });
    res.json(bin);
});

app.listen(PORT, () => {
    console.log(`[+] E2E Encrypted Code Bin SaaS running on port ${PORT}`);
    console.log(`[!] Zero-Knowledge Architecture Active: The server cannot read the pastes.`);
});
