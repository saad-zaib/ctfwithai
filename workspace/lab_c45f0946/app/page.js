import ProfileForm from './components/ProfileForm';

export default function Home() {
  return (
    <div style={{ minHeight: '100vh', background: '#0f0f1a' }}>
      {/* Header */}
      <header style={{
        background: '#1e1e2e',
        borderBottom: '1px solid #2e2e3e',
        padding: '1rem 2rem'
      }}>
        <div style={{
          maxWidth: '1200px',
          margin: '0 auto',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <div style={{
              width: '32px',
              height: '32px',
              background: 'linear-gradient(135deg, #7c3aed 0%, #a855f7 100%)',
              borderRadius: '8px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontWeight: 'bold',
              fontSize: '18px'
            }}>D</div>
            <h1 style={{ fontSize: '1.5rem', fontWeight: '600' }}>DevHub</h1>
          </div>
          <nav style={{ display: 'flex', gap: '1.5rem' }}>
            <a href="#" style={{ color: '#a0a0b0', textDecoration: 'none', fontSize: '0.95rem' }}>Dashboard</a>
            <a href="#" style={{ color: '#7c3aed', textDecoration: 'none', fontSize: '0.95rem' }}>Profile</a>
            <a href="#" style={{ color: '#a0a0b0', textDecoration: 'none', fontSize: '0.95rem' }}>Settings</a>
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main style={{
        maxWidth: '800px',
        margin: '0 auto',
        padding: '3rem 2rem'
      }}>
        <div style={{ marginBottom: '2rem' }}>
          <h2 style={{ fontSize: '2rem', fontWeight: '600', marginBottom: '0.5rem' }}>
            Your Developer Profile
          </h2>
          <p style={{ color: '#a0a0b0', fontSize: '1rem' }}>
            Update your profile information to showcase your skills and experience to the community.
          </p>
        </div>

        <ProfileForm />

        {/* Info Cards */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))',
          gap: '1.5rem',
          marginTop: '3rem'
        }}>
          <div style={{
            background: '#1e1e2e',
            padding: '1.5rem',
            borderRadius: '12px',
            border: '1px solid #2e2e3e'
          }}>
            <div style={{
              width: '40px',
              height: '40px',
              background: 'rgba(124, 58, 237, 0.2)',
              borderRadius: '8px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              marginBottom: '1rem',
              fontSize: '20px'
            }}>👤</div>
            <h3 style={{ fontSize: '1.1rem', marginBottom: '0.5rem' }}>Profile Visibility</h3>
            <p style={{ color: '#a0a0b0', fontSize: '0.9rem', lineHeight: '1.5' }}>
              Your profile is visible to all DevHub members and recruiters.
            </p>
          </div>

          <div style={{
            background: '#1e1e2e',
            padding: '1.5rem',
            borderRadius: '12px',
            border: '1px solid #2e2e3e'
          }}>
            <div style={{
              width: '40px',
              height: '40px',
              background: 'rgba(124, 58, 237, 0.2)',
              borderRadius: '8px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              marginBottom: '1rem',
              fontSize: '20px'
            }}>🔒</div>
            <h3 style={{ fontSize: '1.1rem', marginBottom: '0.5rem' }}>Data Security</h3>
            <p style={{ color: '#a0a0b0', fontSize: '0.9rem', lineHeight: '1.5' }}>
              Your information is securely stored and never shared without permission.
            </p>
          </div>

          <div style={{
            background: '#1e1e2e',
            padding: '1.5rem',
            borderRadius: '12px',
            border: '1px solid #2e2e3e'
          }}>
            <div style={{
              width: '40px',
              height: '40px',
              background: 'rgba(124, 58, 237, 0.2)',
              borderRadius: '8px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              marginBottom: '1rem',
              fontSize: '20px'
            }}>⚡</div>
            <h3 style={{ fontSize: '1.1rem', marginBottom: '0.5rem' }}>Instant Updates</h3>
            <p style={{ color: '#a0a0b0', fontSize: '0.9rem', lineHeight: '1.5' }}>
              Changes to your profile are reflected immediately across the platform.
            </p>
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer style={{
        background: '#1e1e2e',
        borderTop: '1px solid #2e2e3e',
        padding: '2rem',
        marginTop: '4rem',
        textAlign: 'center',
        color: '#a0a0b0',
        fontSize: '0.9rem'
      }}>
        <p>© 2024 DevHub. Built with Next.js and React Server Components.</p>
      </footer>
    </div>
  );
}
