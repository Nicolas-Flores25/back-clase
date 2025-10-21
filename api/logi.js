app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        // buscar usuario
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

        res.json({ 
            message: 'Login successful', 
            user: { id: user.id, name: user.name } 
        });
    } catch (error) {
        res.status(500).json({ error: 'Error logging in' });
    }
});