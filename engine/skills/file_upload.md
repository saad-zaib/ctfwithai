# Unrestricted File Upload
CWE-434 | OWASP A04:2021 Insecure Design

## Vulnerable Pattern
```python
@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['file']
    f.save(os.path.join('uploads', f.filename))  # No validation
    return f"Uploaded: /uploads/{f.filename}"
```

## Constraints
- File upload MUST accept ANY file type (no extension/MIME check)
- Uploaded files MUST be accessible via web (served statically)
- Uploading a .py/.php/.js webshell MUST allow code execution
- Flag MUST be in `/flag.txt`, readable via uploaded webshell

## Must NOT
- Validate file extension or MIME type
- Rename uploaded files to safe names
- Store uploads outside the web-accessible directory
- Scan or reject executable content
