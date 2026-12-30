import {
  MAX_POST_GRAPHEMES,
  countGraphemes,
  sanitizeAndValidatePostText,
  tokenizePostSegments,
} from '@newleaf/shared';
import { useState } from 'react';

const INITIAL_DRAFT =
  '160 characters. No image uploads, no phishing links (https://example.com stays plain text), and clean @mentions like @alice 👨‍👩‍👧‍👦';

export const App = () => {
  const [draft, setDraft] = useState<string>(INITIAL_DRAFT);
  const [liked, setLiked] = useState<boolean>(false);

  const graphemes = countGraphemes(draft);
  const remaining = MAX_POST_GRAPHEMES - graphemes;
  const validation = sanitizeAndValidatePostText(draft);
  const segments = tokenizePostSegments(validation.ok ? validation.text : draft);

  return (
    <main className="viewport-shell">
      <header className="top-tabs" aria-label="Feed Selector">
        <span className="tab-inactive">Following</span>
        <span className="tab-divider">|</span>
        <span className="tab-active">For You</span>
      </header>

      <section className="fyp-card" aria-label="160-character post preview">
        <div className="card-body">
          <div className="author-row">
            <span className="procedural-avatar" aria-hidden="true">
              LD
            </span>
            <span className="author-handle">@founder</span>
          </div>

          {/* Safe plain-text + @mention rendering: zero dangerouslySetInnerHTML, zero external links */}
          <p className="post-text" dir="auto">
            {segments.map((segment) =>
              segment.type === 'mention' ? (
                <span key={segment.offset} className="mention-pill">
                  {segment.raw}
                </span>
              ) : (
                <span key={segment.offset}>{segment.value}</span>
              ),
            )}
          </p>
        </div>

        <aside className="right-action-rail" aria-label="Post actions">
          <button
            type="button"
            className={`rail-btn ${liked ? 'rail-btn-active' : ''}`}
            onClick={() => setLiked((prev) => !prev)}
            aria-pressed={liked}
          >
            <span aria-hidden="true">{liked ? '♥' : '♡'}</span>
            <small>{liked ? 43 : 42}</small>
          </button>
          <button type="button" className="rail-btn" aria-label="Open replies">
            <span aria-hidden="true">💬</span>
            <small>12</small>
          </button>
          <button type="button" className="rail-btn" aria-label="Share post link">
            <span aria-hidden="true">↗</span>
            <small>Share</small>
          </button>
        </aside>
      </section>

      <footer className="composer-bar">
        <label htmlFor="draft-input" className="sr-only">
          Test 160-grapheme post validator
        </label>
        <textarea
          id="draft-input"
          rows={2}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="Write up to 160 characters..."
        />
        <div className="composer-meta">
          <span className={validation.ok ? 'status-valid' : 'status-invalid'}>
            {validation.ok ? 'Valid 160-char card' : validation.message}
          </span>
          <span className={remaining < 0 ? 'counter-over' : 'counter-ok'}>
            {graphemes} / {MAX_POST_GRAPHEMES}
          </span>
        </div>
      </footer>
    </main>
  );
};
