import { useState } from 'react';

export default function Home() {
  const [text, setText] = useState('');
  const handleSubmit = (e) => {
    e.preventDefault();
    fetch('/api/submit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text })
    });
  };

  return (
    <div style={{ backgroundColor: '#1a1a2e', minHeight: '100vh', display: 'flex', justifyContent: 'center', alignItems: 'center' }}>
      <div style={{ backgroundColor: '#161622', padding: '2rem', borderRadius: '10px', width: '300px', boxShadow: '0 4px 6px rgba(0,0,0,0.1)' }}>
        <h1 style={{ color: '#cdd6f4', textAlign: 'center' }}>Note Taker</h1>
        <form onSubmit={handleSubmit}>
          <input
            type="text"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Enter your note"
            style={{ width: '100%', padding: '0.5rem', marginBottom: '1rem', backgroundColor: '#2c2c3e', color: '#cdd6f4', border: '1px solid #45456a' }}
          />
          <button type="submit" style={{ width: '100%', padding: '0.5rem', backgroundColor: '#74c7ec', color: '#1a1a2e', border: 'none', borderRadius: '5px', cursor: 'pointer' }}>Save Note</button>
        </form>
      </div>
    </div>
  );
}