import { NextResponse } from 'next/server';

export async function POST(request) {
  const { text } = await request.json();
  // This endpoint is intentionally vulnerable due to React 19.0.0/Next.js 15.0.0 deserialization
  // The server will attempt to deserialize user-controlled input
  return NextResponse.json({ success: true, message: 'Note saved!' });
}