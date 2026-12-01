'use server'

import { getServerSession } from 'next-auth'
import { revalidatePath } from 'next/cache'
import { authOptions } from '@/lib/auth'
import { prisma } from '@/lib/prisma'

export async function updateInvoice(id: string, data: Record<string, unknown>) {
  const session = await getServerSession(authOptions)
  if (!session) throw new Error('Unauthorized')
  await prisma.invoice.update({ where: { id }, data })
  revalidatePath('/dashboard/invoices')
}

export async function deleteInvoice(id: string) {
  const session = await getServerSession(authOptions)
  if (!session?.user) throw new Error('Unauthorized')
  const userId = (session.user as { id: string }).id
  await prisma.invoice.deleteMany({ where: { id, userId } })
  revalidatePath('/dashboard/invoices')
}
