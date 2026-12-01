import React from 'react';

export function Review({ rating, body, author }: { rating: number; body: string; author: string }) {
  // React escapes interpolated text, so user-written review content cannot inject markup.
  return (
    <article className="review">
      <header>
        <strong>{author}</strong> <span aria-label={`${rating} stars`}>{'★'.repeat(rating)}</span>
      </header>
      <p>{body}</p>
    </article>
  );
}
