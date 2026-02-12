const express = require('express');
const mysql = require('mysql');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');

const app = express();

// Hardcoded credentials
const dbConfig = {
    host: 'localhost',
    user: 'root',
    password: 'admin123',
    database: 'production'
};

const API_SECRET = 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';
const JWT_SECRET = 'super-secret-jwt-key-never-share';

app.get('/user', (req, res) => {
    const userId = req.query.id;
    const connection = mysql.createConnection(dbConfig);
    
    // SQL Injection vulnerability
    const query = `SELECT * FROM users WHERE id = ${userId}`;
    connection.query(query, (err, results) => {
        if (err) throw err;
        res.json(results);
    });
});

app.get('/file', (req, res) => {
    const filename = req.query.name;
    // Path traversal vulnerability
    const filePath = path.join(__dirname, 'public', filename);
    res.sendFile(filePath);
});

app.get('/ping', (req, res) => {
    const host = req.query.host;
    // Command injection vulnerability
    exec(`ping -c 4 ${host}`, (err, stdout, stderr) => {
        res.send(stdout || stderr);
    });
});

app.get('/welcome', (req, res) => {
    const name = req.query.name;
    // XSS vulnerability
    res.send(`<html><body><h1>Welcome, ${name}!</h1></body></html>`);
});

app.listen(3000, () => {
    console.log('Server running on port 3000');
});
