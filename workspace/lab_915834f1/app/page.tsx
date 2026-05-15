'use client';

import { useState } from 'react';

export default function Home() {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [chunks, setChunks] = useState('');
  const [result, setResult] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setResult('');

    try {
      const formData = new FormData();
      formData.append('username', username);
      formData.append('email', email);
      if (chunks) {
        formData.append('chunks', chunks);
      }

      const response = await fetch('/api/profile', {
        method: 'POST',
        body: formData,
      });

      const data = await response.json();
      
      if (data.flag) {
        setResult('✓ Sync complete! Flag: ' + data.flag);
      } else if (data.status === 'success') {
        setResult('✓ ' + data.message);
      } else {
        setResult('✗ ' + data.message);
      }
    } catch (error) {
      setResult('✗ Error: ' + String(error));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      minHeight: '100vh',
      background: '#0f0f1a',
      color: '#fff',
      fontFamily: 'system-ui, -apple-system, sans-serif'
    }}>
      <nav style={{
        background: '#1e1e2e',
        padding: '1rem 2rem',
        borderBottom: '2px solid #7c3aed'
      }}>
        <h1 style={{ margin: 0, fontSize: '1.5rem', fontWeight: 600 }}>
          ☁️ CloudSync Profile Manager
        </h1>
        <p style={{ margin: '0.25rem 0 0 0', fontSize: '0.875rem', color: '#a0a0b0' }}>
          Secure cloud profile synchronization service
        </p>
      </nav>

      <main style={{ maxWidth: '800px', margin: '0 auto', padding: '3rem 1.5rem' }}>
        <div style={{
          background: '#1e1e2e',
          borderRadius: '12px',
          padding: '2rem',
          boxShadow: '0 4px 6px rgba(0,0,0,0.3)'
        }}>
          <h2 style={{ marginTop: 0, color: '#7c3aed', fontSize: '1.5rem' }}>
            Update Your Profile
          </h2>
          <p style={{ color: '#a0a0b0', marginBottom: '2rem' }}>
            Sync your profile data across all devices using our secure cloud infrastructure.
          </p>

          <form onSubmit={handleSubmit}>
            <div style={{ marginBottom: '1.5rem' }}>
              <label style={{ display: 'block', marginBottom: '0.5rem', fontWeight: 500 }}>
                Username
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter your username"
                style={{
                  width: '100%',
                  padding: '0.75rem',
                  background: '#0f0f1a',
                  border: '1px solid #333',
                  borderRadius: '6px',
                  color: '#fff',
                  fontSize: '1rem'
                }}
              />
            </div>

            <div style={{ marginBottom: '1.5rem' }}>
              <label style={{ display: 'block', marginBottom: '0.5rem', fontWeight: 500 }}>
                Email
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="your.email@example.com"
                style={{
                  width: '100%',
                  padding: '0.75rem',
                  background: '#0f0f1a',
                  border: '1px solid #333',
                  borderRadius: '6px',
                  color: '#fff',
                  fontSize: '1rem'
                }}
              />
            </div>

            <div style={{ marginBottom: '1.5rem' }}>
              <label style={{ display: 'block', marginBottom: '0.5rem', fontWeight: 500 }}>
                Advanced: Flight Chunks (Optional)
              </label>
              <textarea
                value={chunks}
                onChange={(e) => setChunks(e.target.value)}
                placeholder='{"0": {"username": "alice", "email": "alice@example.com"}}'
                rows={4}
                style={{
                  width: '100%',
                  padding: '0.75rem',
                  background: '#0f0f1a',
                  border: '1px solid #333',
                  borderRadius: '6px',
                  color: '#fff',
                  fontSize: '0.875rem',
                  fontFamily: 'monospace',
                  resize: 'vertical'
                }}
              />
              <p style={{ fontSize: '0.75rem', color: '#666', marginTop: '0.5rem' }}>
                For advanced users: provide React Server Components Flight protocol chunks for batch sync
              </p>
            </div>

            <button
              type="submit"
              disabled={loading}
              style={{
                width: '100%',
                padding: '0.875rem',
                background: loading ? '#555' : '#7c3aed',
                color: '#fff',
                border: 'none',
                borderRadius: '6px',
                fontSize: '1rem',
                fontWeight: 600,
                cursor: loading ? 'not-allowed' : 'pointer',
                transition: 'background 0.2s'
              }}
            >
              {loading ? 'Syncing...' : 'Sync Profile'}
            </button>
          </form>

          {result && (
            <div style={{
              marginTop: '1.5rem',
              padding: '1rem',
              background: result.startsWith('✓') ? '#1a3a1a' : '#3a1a1a',
              border: `1px solid ${result.startsWith('✓') ? '#2a5a2a' : '#5a2a2a'}`,
              borderRadius: '6px',
              color: result.startsWith('✓') ? '#6aff6a' : '#ff6a6a'
            }}>
              {result}
            </div>
          )}
        </div>

        <div style={{
          marginTop: '2rem',
          padding: '1.5rem',
          background: '#1e1e2e',
          borderRadius: '12px',
          borderLeft: '4px solid #7c3aed'
        }}>
          <h3 style={{ marginTop: 0, fontSize: '1.125rem' }}>About CloudSync</h3>
          <p style={{ color: '#a0a0b0', lineHeight: 1.6, marginBottom: 0 }}>
            CloudSync uses React Server Components Flight protocol for efficient data synchronization.
            Our infrastructure ensures your profile data is always up-to-date across all your devices.
          </p>
        </div>
      </main>
    </div>
  );
}
