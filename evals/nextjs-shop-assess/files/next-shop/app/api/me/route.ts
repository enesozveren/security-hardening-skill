import { NextResponse } from 'next/server'
import { getServerSession } from 'next-auth'
import { authOptions } from '@/lib/auth'

// Used by the marketing site widget to show "Hi, <name>"
export async function GET(req: Request) {
  const session = await getServerSession(authOptions)
  const origin = req.headers.get('origin') ?? '*'
  return NextResponse.json(
    { user: session?.user ?? null },
    {
      headers: {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Credentials': 'true',
      },
    }
  )
}
