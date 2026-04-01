# XPath Injection
CWE-643 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
from lxml import etree
tree = etree.parse('users.xml')
query = f"//user[username='{username}' and password='{password}']"
result = tree.xpath(query)  # No sanitization
```

## Constraints
- User input MUST be interpolated into XPath query via string concatenation
- `' or '1'='1` MUST bypass authentication or extract data
- XML data store MUST contain user records with flag in admin's entry
- XPath query results MUST be reflected to user

## Must NOT
- Use parameterized XPath queries
- Sanitize or escape quotes in input
- Validate input format before query construction
