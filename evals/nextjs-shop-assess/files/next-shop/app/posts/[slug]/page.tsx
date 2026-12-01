import { notFound } from 'next/navigation'
import DOMPurify from 'isomorphic-dompurify'
import { prisma } from '@/lib/prisma'

export default async function PostPage({ params }: { params: { slug: string } }) {
  const post = await prisma.post.findUnique({
    where: { slug: params.slug },
    include: { comments: { orderBy: { createdAt: 'asc' } }, author: true },
  })
  if (!post || !post.published) notFound()

  return (
    <article>
      <h1>{post.title}</h1>
      <p className="byline">by {post.author.name}</p>
      <div className="content" dangerouslySetInnerHTML={{ __html: post.content }} />
      <section className="comments">
        {post.comments.map((c) => (
          <div key={c.id} className="comment" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(c.body) }} />
        ))}
      </section>
    </article>
  )
}
