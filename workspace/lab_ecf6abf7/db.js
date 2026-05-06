const sqlite3 = require('sqlite3').verbose();
const fs = require('fs');
const path = require('path');

const dbPath = path.join(__dirname, 'data.sqlite');
const firstRun = !fs.existsSync(dbPath);
const db = new sqlite3.Database(dbPath);

db.configure('busyTimeout', 2000);

if (firstRun) {
  db.serialize(() => {
    db.run('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, balance INTEGER)');
    db.run('CREATE TABLE coupons (id INTEGER PRIMARY KEY, code TEXT UNIQUE, value INTEGER, used INTEGER)');
    db.run("INSERT INTO users (id, username, balance) VALUES (1, 'player', 100)");
    db.run("INSERT INTO coupons (id, code, value, used) VALUES (1, 'GIFT-100', 100, 0)");
  });
}

module.exports = db;