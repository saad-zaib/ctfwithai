CREATE DATABASE IF NOT EXISTS usersdb;
USE usersdb;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL,
  email VARCHAR(100) NOT NULL
);

INSERT INTO users (username, email) VALUES
('alice', 'alice@example.com'),
('bob', 'bob@example.com'),
('charlie', 'charlie@example.com');

CREATE TABLE IF NOT EXISTS flags (
  flag VARCHAR(255) NOT NULL
);

INSERT INTO flags (flag) VALUES ('CTF{INJECTIO_144DB949}');