from flask import Flask
import os
app = Flask(__name__)
FLAG = os.environ.get('FLAG', 'CTF{flag_not_set}')

@app.route('/')
def index():
    return '<h1>CTF Challenge</h1>'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3005)
