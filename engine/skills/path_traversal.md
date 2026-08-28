# Path / Directory Traversal
CWE-22 | OWASP A01:2021 Broken Access Control

## Vulnerable Pattern
```javascript
app.get('/file', (req, res) => {
    const filename = req.query.name;
    const filepath = path.join(__dirname, 'uploads', filename);
    res.sendFile(filepath);  // No path sanitization
});
```

## Constraints
- User input MUST control the file path with NO sanitization
- `../../../etc/passwd` MUST be readable
- Flag MUST be in `/flag.txt` or a known path outside the web root
- The path traversal MUST escape the intended directory

## Must NOT
- path.normalize() or path.resolve() with boundary check
- Reject or strip `..` sequences
- Whitelist allowed filenames
- chroot or jail the file access
