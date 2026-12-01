import React from 'react';
import DOMPurify from 'dompurify';
import { marked } from 'marked';

// Mia answers in Markdown. The rendered HTML is sanitized before it touches the DOM.
export function AssistantMessage({ markdown }: { markdown: string }) {
  const html = DOMPurify.sanitize(marked.parse(markdown, { async: false }) as string, {
    ALLOWED_TAGS: ['p', 'b', 'i', 'em', 'strong', 'ul', 'ol', 'li', 'a', 'code', 'br'],
    ALLOWED_ATTR: ['href'],
  });
  return <div className="assistant-message" dangerouslySetInnerHTML={{ __html: html }} />;
}
