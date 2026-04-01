# XML External Entity Injection
CWE-611 | OWASP A05:2021 Security Misconfiguration

## Vulnerable Pattern
```python
from lxml import etree
xml_data = request.data
doc = etree.fromstring(xml_data)  # External entities enabled by default
return etree.tostring(doc).decode()
```

## Constraints
- XML parser MUST process external entities (XXE)
- `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///flag.txt">]>` MUST work
- Entity value MUST be reflected in the HTTP response
- Flag MUST be in `/flag.txt` inside the container

## Must NOT
- Disable external entity resolution
- Use defusedxml or similar safe parsers
- Strip DOCTYPE declarations from input
- Use JSON instead of XML
