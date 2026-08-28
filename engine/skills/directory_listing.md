# Directory Listing / Information Disclosure
CWE-548 | OWASP A05:2021 Security Misconfiguration

## Vulnerable Pattern
```javascript
app.use('/files', express.static('data', { dotfiles: 'allow' }));
// Or
app.use(serveIndex('data', { icons: true }));
```

## Constraints
- Directory listing MUST be enabled on a path containing sensitive files
- Browsing the directory MUST reveal hidden/sensitive files
- Flag MUST be in a file discoverable only through directory listing
  (e.g., .secret_flag.txt, backup/, hidden in a subdirectory)
- File names MUST not be guessable without the listing

## Must NOT
- Disable directory listing
- Require authentication to browse files
- Hide dotfiles
- Index pages that prevent listing
