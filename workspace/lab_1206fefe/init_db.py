import sqlite3

conn = sqlite3.connect('lab.db')
cur = conn.cursor()

cur.execute('DROP TABLE IF EXISTS employees')
cur.execute('DROP TABLE IF EXISTS secrets')

cur.execute('''
CREATE TABLE employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL
)
''')

cur.execute('''
CREATE TABLE secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_key TEXT NOT NULL,
    secret_value TEXT NOT NULL
)
''')

cur.executemany(
    'INSERT INTO employees (username, full_name, role) VALUES (?, ?, ?)',
    [
        ('jdoe', 'Jordan Doe', 'Engineer'),
        ('asmith', 'Avery Smith', 'HR Manager'),
        ('rpatel', 'Riley Patel', 'Security Analyst')
    ]
)

cur.execute(
    'INSERT INTO secrets (secret_key, secret_value) VALUES (?, ?)',
    ('flag', 'CTF{SQLIUNIO_3799FDEE}')
)

conn.commit()
conn.close()
print('Database initialized.')
