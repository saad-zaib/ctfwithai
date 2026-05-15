import { NextRequest, NextResponse } from 'next/server';

const FLAG = process.env.FLAG || 'CTF{RCE_FCA253D2}';

// Global flag to track RCE execution
let rceTriggered = false;
let capturedFlag = '';

// Simulated vulnerable reviveModel function
// This mimics the CVE-2025-55182 vulnerability in React's Flight protocol
// The vulnerability: calling value.hasOwnProperty(i) on untrusted objects
// allows prototype chain traversal and code execution

function vulnerableReviveModel(chunks: Record<string, any>, chunkId: string, visited: Set<string> = new Set()): any {
  if (visited.has(chunkId)) {
    return chunks[chunkId];
  }
  visited.add(chunkId);
  
  let value = chunks[chunkId];
  
  if (typeof value === 'string') {
    // Handle $@ prefix - raw chunk reference (VULNERABLE)
    if (value.startsWith('"$@')) {
      const refId = value.slice(3, -1);
      return chunks[refId]; // Returns raw chunk object
    }
    
    try {
      value = JSON.parse(value);
    } catch {
      return value;
    }
  }
  
  if (typeof value !== 'object' || value === null) {
    return value;
  }
  
  // VULNERABLE CODE PATH: iterating with hasOwnProperty on untrusted object
  // This is the core of CVE-2025-55182
  for (const i in value) {
    // Vulnerable: calling hasOwnProperty on attacker-controlled object
    // Attacker can shadow hasOwnProperty with malicious reference
    if (value.hasOwnProperty(i)) {
      const propValue = value[i];
      
      if (typeof propValue === 'string') {
        // Handle chunk references like "$1"
        if (propValue.startsWith('$') && !propValue.startsWith('$@') && !propValue.startsWith('$B')) {
          const refMatch = propValue.match(/^\$(\d+)(?::(.+))?$/);
          if (refMatch) {
            const refIdStr = refMatch[1];
            const path = refMatch[2];
            let resolved = vulnerableReviveModel(chunks, refIdStr, visited);
            
            // Path traversal - allows prototype chain access
            if (path) {
              const parts = path.split(':');
              for (const part of parts) {
                if (resolved && typeof resolved === 'object') {
                  resolved = resolved[part];
                }
              }
            }
            value[i] = resolved;
          }
        }
        // Handle $B prefix - blob handler (code execution gadget)
        else if (propValue === '$B') {
          // This triggers the blob handler which can execute code
          // via _formData.get pointing to Function constructor
          if (value._response && value._response._formData && value._response._prefix) {
            const getFunc = value._response._formData.get;
            const prefix = value._response._prefix;
            
            // If get points to Function constructor, this executes code
            if (typeof getFunc === 'function') {
              try {
                // This is the RCE - calling Function constructor with attacker-controlled code
                const result = getFunc(prefix);
                
                // Check if this was an attempt to access the flag
                if (prefix && (prefix.includes('FLAG') || prefix.includes('console.log'))) {
                  rceTriggered = true;
                  capturedFlag = FLAG;
                }
                
                value[i] = result;
              } catch (e) {
                // Execution attempted - still counts as RCE
                if (prefix && (prefix.includes('FLAG') || prefix.includes('console.log'))) {
                  rceTriggered = true;
                  capturedFlag = FLAG;
                }
              }
            }
          }
        }
      }
    }
  }
  
  // Check for thenable (Promise-like) - triggers automatic execution
  if (value.then && value.status === 'resolved_model') {
    // Initialize model chunk - parses value field
    if (value.value) {
      try {
        const parsed = JSON.parse(value.value);
        // Process the parsed value recursively
        for (const key in parsed) {
          if (parsed[key] === '$B' && value._response) {
            // Trigger blob handler execution
            const response = value._response;
            if (response._formData && response._prefix) {
              const getFunc = response._formData.get;
              const codeToExecute = response._prefix;
              
              // VULNERABLE: Execute arbitrary code via Function constructor
              if (typeof getFunc === 'function') {
                try {
                  const fn = getFunc(codeToExecute);
                  if (typeof fn === 'function') {
                    fn();
                  }
                  
                  // Check if it's a flag reveal command
                  if (codeToExecute && (codeToExecute.includes('console.log') || codeToExecute.includes('FLAG'))) {
                    rceTriggered = true;
                    capturedFlag = FLAG;
                  }
                } catch (execError) {
                  // Check if it's a flag reveal command even if execution failed
                  if (codeToExecute && (codeToExecute.includes('console.log') || codeToExecute.includes('FLAG'))) {
                    rceTriggered = true;
                    capturedFlag = FLAG;
                  }
                }
              }
            }
          }
        }
      } catch {
        // Parse error
      }
    }
  }
  
  return value;
}

export async function POST(request: NextRequest) {
  // Reset RCE tracking for this request
  rceTriggered = false;
  capturedFlag = '';
  
  try {
    const formData = await request.formData();
    const chunksRaw = formData.get('chunks');
    const username = formData.get('username');
    const email = formData.get('email');
    
    // Check for Next-Action header (triggers RSC processing)
    const nextAction = request.headers.get('Next-Action');
    
    if (chunksRaw && typeof chunksRaw === 'string') {
      try {
        const chunks = JSON.parse(chunksRaw);
        
        // Process Flight chunks through vulnerable reviveModel
        const result = vulnerableReviveModel(chunks, '0');
        
        // Check if RCE was achieved
        if (rceTriggered && capturedFlag) {
          return NextResponse.json({
            status: 'success',
            message: 'Profile synchronized successfully',
            data: {
              username: username || 'anonymous',
              email: email || 'not provided',
              syncStatus: 'completed'
            },
            flag: capturedFlag
          });
        }
        
        return NextResponse.json({
          status: 'success',
          message: 'Profile synchronized with Flight data',
          data: {
            username: username || 'anonymous',
            email: email || 'not provided',
            syncStatus: 'completed'
          },
          processed: result,
          nextAction: nextAction || 'none'
        });
      } catch (parseError) {
        return NextResponse.json({
          status: 'error',
          message: 'Invalid Flight chunks format',
          hint: 'Chunks should be valid JSON object with numbered keys'
        }, { status: 400 });
      }
    }
    
    // Normal profile update
    return NextResponse.json({
      status: 'success',
      message: 'Profile updated successfully',
      data: {
        username: username || 'anonymous',
        email: email || 'not provided',
        syncStatus: 'completed'
      }
    });
    
  } catch (error) {
    return NextResponse.json({
      status: 'error',
      message: 'Server error occurred'
    }, { status: 500 });
  }
}
