import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'CloudSync Profile Manager',
  description: 'Secure cloud profile synchronization service',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
