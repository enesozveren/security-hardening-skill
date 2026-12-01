'use server'

import { getServerSession } from 'next-auth'
import { redirect } from 'next/navigation'
import { authOptions } from '@/lib/auth'
import { prisma } from '@/lib/prisma'

export async function createPost(formData: FormData) {
  const session = await getServerSession(authOptions)
  if (!session?.user) throw new Error('Unauthorized')
  const authorId = (session.user as { id: string }).id
  const title = String(formData.get('title') ?? '')
  const content = String(formData.get('content') ?? '')
  const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '-')
  await prisma.post.create({ data: { title, content, slug, authorId } })
  redirect(`/posts/${slug}`)
}

export async function addComment(postId: string, body: string) {
  const session = await getServerSession(authOptions)
  if (!session?.user) throw new Error('Unauthorized')
  const userId = (session.user as { id: string }).id
  await prisma.comment.create({ data: { postId, body, userId } })
}
