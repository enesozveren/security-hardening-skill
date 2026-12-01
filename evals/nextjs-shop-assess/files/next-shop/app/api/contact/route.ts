import { NextResponse } from 'next/server'
import { summarizeMessage } from '@/lib/ai'

// Public contact form: summarizes the message with AI and forwards it to support.
export async function POST(req: Request) {
  try {
    const { email, message } = await req.json()
    const summary = await summarizeMessage(message)
    await fetch(process.env.SUPPORT_WEBHOOK_URL as string, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, message, summary }),
    })
    return NextResponse.json({ ok: true })
  } catch (e: any) {
    return NextResponse.json({ error: e.message, stack: e.stack }, { status: 500 })
  }
}
