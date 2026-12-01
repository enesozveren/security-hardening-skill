import { NextResponse } from 'next/server'
import { writeFile } from 'fs/promises'
import path from 'path'
import { getServerSession } from 'next-auth'
import { authOptions } from '@/lib/auth'

export async function POST(req: Request) {
  const session = await getServerSession(authOptions)
  if (!session?.user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  const form = await req.formData()
  const file = form.get('file') as File
  const bytes = Buffer.from(await file.arrayBuffer())
  const dest = path.join(process.cwd(), 'public', 'uploads', file.name)
  await writeFile(dest, bytes)
  return NextResponse.json({ url: `/uploads/${file.name}` })
}
