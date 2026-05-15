'use client';

import { useState } from 'react';
import { updateProfile } from '../actions';

export default function ProfileForm() {
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [isError, setIsError] = useState(false);

  async function handleSubmit(formData) {
    setLoading(true);
    setMessage('');
    setIsError(false);
    
    try {
      const result = await updateProfile(formData);
      setMessage(result.message);
      setIsError(!result.success);
    } catch (error) {
      setMessage('An error occurred while updating your profile. Please try again.');
      setIsError(true);
    }
    
    setLoading(false);
  }

  return (
    <div style={{
      background: '#1e1e2e',
      padding: '2rem',
      borderRadius: '12px',
      border: '1px solid #2e2e3e'
    }}>
      <form action={handleSubmit}>
        <div style={{ marginBottom: '1.5rem' }}>
          <label style={{
            display: 'block',
            marginBottom: '0.5rem',
            fontWeight: '500',
            fontSize: '0.95rem',
            color: '#e0e0e0'
          }}>
            Username
          </label>
          <input 
            type="text" 
            name="username" 
            placeholder="johndoe"
            style={{
              width: '100%',
              padding: '0.75rem 1rem',
              background: '#0f0f1a',
              border: '1px solid #2e2e3e',
              borderRadius: '8px',
              color: '#ffffff',
              fontSize: '0.95rem',
              outline: 'none',
              transition: 'border-color 0.2s'
            }}
            onFocus={(e) => e.target.style.borderColor = '#7c3aed'}
            onBlur={(e) => e.target.style.borderColor = '#2e2e3e'}
          />
        </div>

        <div style={{ marginBottom: '1.5rem' }}>
          <label style={{
            display: 'block',
            marginBottom: '0.5rem',
            fontWeight: '500',
            fontSize: '0.95rem',
            color: '#e0e0e0'
          }}>
            Email Address
          </label>
          <input 
            type="email" 
            name="email" 
            placeholder="john@example.com"
            style={{
              width: '100%',
              padding: '0.75rem 1rem',
              background: '#0f0f1a',
              border: '1px solid #2e2e3e',
              borderRadius: '8px',
              color: '#ffffff',
              fontSize: '0.95rem',
              outline: 'none',
              transition: 'border-color 0.2s'
            }}
            onFocus={(e) => e.target.style.borderColor = '#7c3aed'}
            onBlur={(e) => e.target.style.borderColor = '#2e2e3e'}
          />
        </div>

        <div style={{ marginBottom: '1.5rem' }}>
          <label style={{
            display: 'block',
            marginBottom: '0.5rem',
            fontWeight: '500',
            fontSize: '0.95rem',
            color: '#e0e0e0'
          }}>
            Bio
          </label>
          <textarea 
            name="bio" 
            placeholder="Tell us about yourself, your skills, and experience..."
            rows="5"
            style={{
              width: '100%',
              padding: '0.75rem 1rem',
              background: '#0f0f1a',
              border: '1px solid #2e2e3e',
              borderRadius: '8px',
              color: '#ffffff',
              fontSize: '0.95rem',
              outline: 'none',
              transition: 'border-color 0.2s',
              resize: 'vertical',
              fontFamily: 'inherit'
            }}
            onFocus={(e) => e.target.style.borderColor = '#7c3aed'}
            onBlur={(e) => e.target.style.borderColor = '#2e2e3e'}
          />
        </div>

        <div style={{ marginBottom: '1.5rem' }}>
          <label style={{
            display: 'block',
            marginBottom: '0.5rem',
            fontWeight: '500',
            fontSize: '0.95rem',
            color: '#e0e0e0'
          }}>
            GitHub Username
          </label>
          <input 
            type="text" 
            name="github" 
            placeholder="github-username"
            style={{
              width: '100%',
              padding: '0.75rem 1rem',
              background: '#0f0f1a',
              border: '1px solid #2e2e3e',
              borderRadius: '8px',
              color: '#ffffff',
              fontSize: '0.95rem',
              outline: 'none',
              transition: 'border-color 0.2s'
            }}
            onFocus={(e) => e.target.style.borderColor = '#7c3aed'}
            onBlur={(e) => e.target.style.borderColor = '#2e2e3e'}
          />
        </div>

        <div style={{ marginBottom: '1.5rem' }}>
          <label style={{
            display: 'block',
            marginBottom: '0.5rem',
            fontWeight: '500',
            fontSize: '0.95rem',
            color: '#e0e0e0'
          }}>
            Skills (comma-separated)
          </label>
          <input 
            type="text" 
            name="skills" 
            placeholder="JavaScript, React, Node.js, Python"
            style={{
              width: '100%',
              padding: '0.75rem 1rem',
              background: '#0f0f1a',
              border: '1px solid #2e2e3e',
              borderRadius: '8px',
              color: '#ffffff',
              fontSize: '0.95rem',
              outline: 'none',
              transition: 'border-color 0.2s'
            }}
            onFocus={(e) => e.target.style.borderColor = '#7c3aed'}
            onBlur={(e) => e.target.style.borderColor = '#2e2e3e'}
          />
        </div>

        <button 
          type="submit" 
          disabled={loading}
          style={{
            width: '100%',
            padding: '0.875rem 1.5rem',
            background: loading ? '#5a2ba0' : 'linear-gradient(135deg, #7c3aed 0%, #a855f7 100%)',
            color: '#ffffff',
            border: 'none',
            borderRadius: '8px',
            fontSize: '1rem',
            fontWeight: '600',
            cursor: loading ? 'not-allowed' : 'pointer',
            transition: 'transform 0.2s, opacity 0.2s',
            opacity: loading ? 0.7 : 1
          }}
          onMouseEnter={(e) => {
            if (!loading) {
              e.target.style.transform = 'translateY(-1px)';
            }
          }}
          onMouseLeave={(e) => {
            e.target.style.transform = 'translateY(0)';
          }}
        >
          {loading ? 'Updating Profile...' : 'Update Profile'}
        </button>
      </form>

      {message && (
        <div style={{
          marginTop: '1.5rem',
          padding: '1rem',
          background: isError ? 'rgba(239, 68, 68, 0.1)' : 'rgba(124, 58, 237, 0.1)',
          border: `1px solid ${isError ? 'rgba(239, 68, 68, 0.3)' : 'rgba(124, 58, 237, 0.3)'}`,
          borderRadius: '8px',
          color: isError ? '#fca5a5' : '#c4b5fd',
          fontSize: '0.95rem'
        }}>
          {message}
        </div>
      )}
    </div>
  );
}
