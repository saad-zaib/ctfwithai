import sqlite3

conn = sqlite3.connect('eventvault.db')
cur = conn.cursor()

cur.execute('DROP TABLE IF EXISTS attendees')
cur.execute('DROP TABLE IF EXISTS secrets')

cur.execute('''
CREATE TABLE attendees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    handle TEXT NOT NULL,
    full_name TEXT NOT NULL,
    badge_level TEXT NOT NULL,
    company TEXT NOT NULL
)
''')

cur.execute('''
CREATE TABLE secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_name TEXT NOT NULL,
    secret_value TEXT NOT NULL
)
''')

seed_attendees = [
    ('neo_ops', 'Nina Ortega', 'Speaker', 'NullLayer'),
    ('packetpete', 'Peter Lang', 'Standard', 'ByteBridge'),
    ('shellsara', 'Sara Iqbal', 'VIP', 'RedSandbox')
]

cur.executemany(
    'INSERT INTO attendees (handle, full_name, badge_level, company) VALUES (?, ?, ?, ?)',
    seed_attendees
)

cur.execute(
    'INSERT INTO secrets (secret_name, secret_value) VALUES (?, ?)',
    ('production_flag', 'CTF{SQLIUNIO_BBCC126B}')
)

conn.commit()
conn.close()
print('Database initialized.')
