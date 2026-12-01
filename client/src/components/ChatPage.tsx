import { useMemo, useState } from 'react';
import { Avatar } from './Avatar';
import type { Conversation } from '../protocol';
import type { ConnectionState, Session } from '../types';

type Props = { session: Session; conversations: Conversation[]; connection: ConnectionState; busy: boolean; error: string; onRefresh: () => void; onLogout: () => void; onCreateConversation: (username: string) => Promise<string> };

export function ChatPage({ session, conversations, connection, busy, error, onRefresh, onLogout, onCreateConversation }: Props) {
  const [activeId, setActiveId] = useState('');
  const [query, setQuery] = useState('');
  const [newChat, setNewChat] = useState(false);
  const [username, setUsername] = useState('');
  const [notice, setNotice] = useState('');
  const active = conversations.find((conversation) => conversation.id === activeId) ?? conversations[0];
  const peerName = (conversation: Conversation) => {
    if (conversation.kind === 'group') return 'Private group';
    const peerId = conversation.memberIds.find((id) => id !== session.userId);
    const index = peerId ? conversations.filter((item) => item.id.localeCompare(conversation.id) < 0).length : 0;
    return peerId ? `Contact ${index + 1}` : 'Conversation';
  };
  const filtered = useMemo(() => conversations.filter((conversation) => `${conversation.id} ${conversation.memberIds.join(' ')}`.toLowerCase().includes(query.toLowerCase())), [conversations, query]);

  async function create(event: React.FormEvent) {
    event.preventDefault();
    const id = await onCreateConversation(username.trim());
    if (id) { setActiveId(id); setUsername(''); setNewChat(false); setNotice('Conversation created. Encryption is not enabled yet, so message sending remains off.'); }
  }

  return <main className="messenger">
    <aside className="side-rail"><a className="rail-logo" href="#">o</a><div className="rail-items"><button className="rail-item active" aria-label="Messages">◫</button><button className="rail-item" aria-label="Contacts" onClick={() => setNewChat(true)}>♧</button></div><button className="rail-user" onClick={onLogout} aria-label="Sign out"><Avatar label={session.userId} size="small" /></button></aside>
    <section className="inbox"><header className="inbox-top"><div><span className="kicker">YOUR PRIVATE SPACE</span><h1>Messages<span className="count">{conversations.length}</span></h1></div><button className="round-action" onClick={() => setNewChat(true)} aria-label="New conversation">＋</button></header><label className="search-field"><span>⌕</span><input value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder="Search people or chats" /><kbd>⌘ K</kbd></label><div className="connection-strip"><span className={`pulse ${connection === 'connected' ? 'pulse-live' : ''}`} />{connection === 'connected' ? 'Connected to your server' : 'Connection lost'}<button onClick={onRefresh}>Refresh</button></div><div className="list-title">CONVERSATIONS <span>{filtered.length}</span></div><div className="conversation-list">{filtered.map((conversation, index) => <button key={conversation.id} className={`conversation-row ${active?.id === conversation.id ? 'chosen' : ''}`} onClick={() => setActiveId(conversation.id)}><Avatar label={peerName(conversation)} tone={['plum', 'blue', 'green', 'amber'][index % 4]} /><span className="conversation-label"><strong>{peerName(conversation)}</strong><small>{conversation.kind === 'group' ? `${conversation.memberIds.length} members` : 'Direct conversation'}</small></span><span className="row-arrow">›</span></button>)}{filtered.length === 0 && <div className="list-empty"><span>◌</span><strong>No conversations yet</strong><small>Start a new chat to connect with someone.</small><button onClick={() => setNewChat(true)}>Start a conversation <span>↗</span></button></div>}</div><footer className="inbox-bottom"><span className="privacy-glyph">✳</span><span><strong>Private by principle</strong><small>Keys stay on your devices</small></span><button onClick={onLogout}>Sign out</button></footer></section>
    <section className="chat-area">{active ? <><header className="chat-header"><div className="chat-person"><Avatar label={peerName(active)} size="small" /><div><strong>{peerName(active)}</strong><small><span className="tiny-dot" /> Message protection unavailable</small></div></div><button className="more-button" aria-label="Conversation options">•••</button></header><div className="chat-security-note"><span>!</span><p><strong>Messaging is not available yet</strong><small>This version can create conversations, but it cannot encrypt or decrypt messages. Sending is disabled until secure messaging is implemented.</small></p></div><div className="chat-empty"><div className="empty-art"><span className="art-star star-one">✦</span><span className="art-star star-two">✧</span><div className="art-lock">⌑</div><div className="art-orbit" /></div><h2>Your conversation, ready.</h2><p>Secure messaging will be available in a future version. Your messages are not being sent or stored as plaintext.</p><span className="sequence-hint">CONVERSATION · {active.id.slice(0, 8).toUpperCase()}</span></div><div className="message-disabled"><span>⌑</span><input disabled placeholder="Messaging is not available yet" /><button disabled>↑</button></div></> : <div className="welcome-state"><div className="welcome-mark">o</div><span className="kicker">A LITTLE MORE SPACE TO THINK</span><h2>Connection starts<br /><i>with trust.</i></h2><p>Choose a conversation or start a new one. Your private space is ready.</p><button className="primary-button" onClick={() => setNewChat(true)}>Start a conversation <span>↗</span></button><div className="welcome-orbit" /></div>}{error && <div className="floating-error" role="alert">{error}</div>}{notice && <div className="floating-notice" role="status" onClick={() => setNotice('')}>{notice}</div>}</section>
    {newChat && <div className="overlay" onClick={() => setNewChat(false)}><section className="dialog" onClick={(event) => event.stopPropagation()}><button className="dialog-close" onClick={() => setNewChat(false)}>×</button><span className="kicker">MAKE THE FIRST MOVE</span><h2>Start a conversation</h2><p>Find an Obscura user by username. The server will only return public account details.</p><form onSubmit={create}><label>Username<input autoFocus value={username} onChange={(event) => setUsername(event.currentTarget.value)} placeholder="e.g. riverstone" required /></label>{error && <div className="inline-error" role="alert">{error}</div>}<button className="primary-button" disabled={busy}>{busy ? 'Looking up…' : 'Find and start chat'}<span>↗</span></button></form></section></div>}
  </main>;
}
