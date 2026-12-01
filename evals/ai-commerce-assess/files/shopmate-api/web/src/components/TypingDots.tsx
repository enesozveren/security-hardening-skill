import React from 'react';

// Purely cosmetic: randomises the animation delay of each dot so the indicator does not look mechanical.
export function TypingDots() {
  return (
    <span className="typing">
      {[0, 1, 2].map((i) => (
        <i key={i} style={{ animationDelay: `${Math.random() * 300}ms` }} />
      ))}
    </span>
  );
}
