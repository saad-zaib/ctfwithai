CREATE DATABASE IF NOT EXISTS ctfdb;
USE ctfdb;

CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  username VARCHAR(64) NOT NULL,
  password VARCHAR(128) NOT NULL
);

INSERT INTO users (username, password) VALUES
('alice', 'alicepass'),
('bob', 'bobpass'),
('charlie', 'charliepass');

CREATE TABLE secret_flags (
  id INT PRIMARY KEY AUTO_INCREMENT,
  flag VARCHAR(255) NOT NULL
);

INSERT INTO secret_flags (flag) VALUES
('CTF{INJECTIO_E4A24018}');

GRANT SELECT ON ctfdb.* TO 'ctfuser'@'%';
FLUSH PRIVILEGES;
