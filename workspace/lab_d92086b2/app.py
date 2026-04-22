from flask import Flask, request, render_template_string, make_response

app = Flask(__name__)

@app.route('/')
def index():
    response = make_response(render_template_string("<h1 style='text-align: center; background: #1a1a2e; color: #f0f0f0; padding: 20px;'>Security Blog Search</h1>"))
    response.set_cookie('flag', 'CTF{XSSREFLE_A10D4582}', httponly=True)
    return response

@app.route('/search')
def search():
    q = request.args.get('q', '')
    # VULNERABLE: XSS Reflected (user input reflected directly into HTML without escaping)
    return render_template_string(f'<div style="text-align: center; background: #1a1a2e; color: #f0f0f0; padding: 20px; margin-top: 20px;"><h2>Search Results</h2><p>Results for: {q}</p></div>')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)