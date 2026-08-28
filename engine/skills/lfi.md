# Local File Inclusion
CWE-98 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
page = request.args.get('page', 'home')
return render_template_string(open(f"templates/{page}.html").read())
```

## Constraints
- User input MUST control which file is read/included
- `page=../../../etc/passwd` MUST work to read arbitrary files
- Flag MUST be in `/flag.txt` readable via LFI
- No extension enforcement or path restriction

## Must NOT
- Whitelist allowed page names
- Strip or reject path separators (/ or ..)
- Enforce file extension (.html, .php)
- Validate path is within expected directory
