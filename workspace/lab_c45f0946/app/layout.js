export const metadata = {
  title: 'DevHub - Developer Profile Manager',
  description: 'Manage your developer profile and showcase your skills'
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <head>
        <style>{`
          * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
          }
          body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: #0f0f1a;
            color: #ffffff;
            min-height: 100vh;
          }
        `}</style>
      </head>
      <body>
        {children}
      </body>
    </html>
  );
}
