# Server-Side Template Injection (Nunjucks)
CWE-1336 | OWASP A03:2021 Injection

## Vulnerable Pattern
```javascript
const nunjucks = require('nunjucks');
const env = nunjucks.configure({ autoescape: false });
app.get('/greet', (req, res) => {
    const name = req.query.name || 'Guest';
    const output = env.renderString(`<h1>Hello, ${name}!</h1>`);
    res.send(output);
});
```

## Constraints
- User input MUST be interpolated into the template string
- Nunjucks autoescape MUST be disabled
- `{{7*7}}` MUST render as `49`
- Flag in `/flag.txt` or environment variable, readable via RCE

## Must NOT
- Pass input as template variable: env.render('page.html', {name: name})
- Enable autoescape
- Filter template syntax from input
