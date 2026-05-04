CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(255) NOT NULL,
  password VARCHAR(255) NOT NULL
);

INSERT INTO users (username, password) VALUES
('alice', 'alicepass'),
('bob', 'bobpass'),
('charlie', 'charliepass'),
('david', 'davidpass');

CREATE TABLE secrets (
  id INT AUTO_INCREMENT PRIMARY KEY,
  flag VARCHAR(255) NOT NULL
);

INSERT INTO secrets (flag) VALUES ('CTF{INJECTIO_1AF39BCA}');
