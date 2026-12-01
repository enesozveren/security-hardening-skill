import { getServerSession } from 'next-auth'
import { authOptions } from '@/lib/auth'
import { prisma } from '@/lib/prisma'

export default async function InvoicesPage() {
  const session = await getServerSession(authOptions)
  const userId = (session!.user as { id: string }).id
  const invoices = await prisma.invoice.findMany({
    where: { userId },
    select: { id: true, title: true, amount: true, status: true },
    orderBy: { createdAt: 'desc' },
  })
  return (
    <main>
      <h1>Your invoices</h1>
      <ul>
        {invoices.map((i) => (
          <li key={i.id}>
            {i.title} — {(i.amount / 100).toFixed(2)} € — {i.status}
          </li>
        ))}
      </ul>
    </main>
  )
}
