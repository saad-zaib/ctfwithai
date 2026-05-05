CREATE DATABASE IF NOT EXISTS vulnlab;
USE vulnlab;

CREATE TABLE IF NOT EXISTS users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  username VARCHAR(100) NOT NULL,
  email VARCHAR(255) NOT NULL
);

INSERT INTO users (username, email) VALUES
('alice', 'alice@example.com'),
('bob', 'bob@example.com'),
('charlie', 'charlie@example.com');

CREATE TABLE IF NOT EXISTS secrets (
  id INT PRIMARY KEY AUTO_INCREMENT,
  secret VARCHAR(255) NOT NULL
);

INSERT INTO secrets (secret) VALUES ('CTF{INJECTIO_D00B865D}');

CREATE USER IF NOT EXISTS 'ctfuser'@'%' IDENTIFIED BY 'ctfpass';
GRANT SELECT ON vulnlab.* TO 'ctfuser'@'%';
FLUSH PRIVILEGES;