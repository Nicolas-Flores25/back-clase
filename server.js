
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const pool = require('./db'); // Importamos la conexión a MySQL

const app = express();
app.use(bodyParser.json());
app.use(cors());

// post
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        // Validar campos 
        if (!name || !email || !password) {
            return res.status(400).json({ error: 'All fields are required' });
        }

      
        const hashedPassword = await bcrypt.hash(password, 10);

        // verificar si existe el usuario
        const [existingUsers] = await pool.execute(
            'SELECT id FROM users WHERE email = ?',
            [email]
        );

        if (existingUsers.length > 0) {
            return res.status(400).json({ error: 'User already exists' });
        }

        // nuevo usuario
        await pool.execute(
            'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
            [name, email, hashedPassword]
        );

        res.status(201).json({ message: 'User created successfully' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error creating user' });
    }
});

// login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // validar campos
        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password are required' });
        }

        // buscar usuarios
        const [users] = await pool.execute(
            'SELECT * FROM users WHERE email = ?',
            [email]
        );

        if (users.length === 0) {
            return res.status(400).json({ error: 'User not found' });
        }

        const user = users[0];
        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
            return res.status(400).json({ error: 'Invalid credentials' });
        }

        // registro realizado
        res.json({ 
            message: 'Login successful', 
            user: { id: user.id, name: user.name, email: user.email } 
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error logging in' });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});