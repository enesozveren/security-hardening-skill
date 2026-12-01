import { NextResponse } from 'next/server'
import { getServerSession } from 'next-auth'
import { authOptions } from '@/lib/auth'
import { prisma } from '@/lib/prisma'

// List the signed-in user's invoices with a computed overdue flag
export async function GET() {
  const session = await getServerSession(authOptions)
  if (!session?.user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  const userId = (session.user as { id: string }).id
  const invoices = await prisma.$queryRaw`
    SELECT id, title, amount, status, "createdAt",
           (status <> 'paid' AND "createdAt" < now() - interval '30 days') AS overdue
    FROM "Invoice"
    WHERE "userId" = ${userId}
    ORDER BY "createdAt" DESC`
  return NextResponse.json(invoices)
}
