from flask import Flask, request, render_template
import mysql.connector
import os

app = Flask(__name__)


def get_db_connection():
    return mysql.connector.connect(
        host=os.getenv('DB_HOST', 'db'),
        port=int(os.getenv('DB_PORT', '3306')),
        user=os.getenv('DB_USER', 'vulnuser'),
        password=os.getenv('DB_PASSWORD', 'vulnpass'),
        database=os.getenv('DB_NAME', 'vulnlab')
    )


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/search')
def search():
    q = request.args.get('q', '')
    conn = get_db_connection()
    cursor = conn.cursor()

    # Deliberately vulnerable SQL concatenation for UNION-based SQLi lab
    query = 'SELECT username, email FROM users WHERE username LIKE "%"' + q + '"%"'
    cursor.execute(query)
    rows = cursor.fetchall()

    cursor.close()
    conn.close()
    return render_template('search.html', q=q, rows=rows, query=query)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000, debug=False)
