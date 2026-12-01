import { NextResponse } from 'next/server'
import { prisma } from '@/lib/prisma'

// Admin dashboard: list all users
export async function GET() {
  const users = await prisma.user.findMany({ orderBy: { createdAt: 'desc' } })
  return NextResponse.json(users)
}
