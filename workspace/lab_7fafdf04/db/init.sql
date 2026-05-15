CREATE DATABASE IF NOT EXISTS ctfdb;
USE ctfdb;

DROP TABLE IF EXISTS users;
CREATE TABLE users (
  id INT PRIMARY KEY,
  username VARCHAR(100),
  email VARCHAR(150)
);

INSERT INTO users (id, username, email) VALUES
(1, 'alice', 'alice@example.com'),
(2, 'bob', 'bob@example.com'),
(3, 'charlie', 'charlie@example.com');

DROP TABLE IF EXISTS secrets;
CREATE TABLE secrets (
  id INT PRIMARY KEY AUTO_INCREMENT,
  secret_name VARCHAR(100),
  secret_value VARCHAR(255)
);

INSERT INTO secrets (secret_name, secret_value) VALUES
('flag', 'CTF{INJECTIO_AE4D39B4}');

CREATE USER IF NOT EXISTS 'ctfuser'@'%' IDENTIFIED BY 'ctfpass';
GRANT SELECT, INSERT, UPDATE, DELETE ON ctfdb.* TO 'ctfuser'@'%';
FLUSH PRIVILEGES;