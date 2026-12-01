import { useCallback, useEffect, useRef, useState } from 'react';
import { authenticate as authenticateFrame, createDirectConversation, findUser, listConversations, login, ObscuraSocket, register, type Conversation } from '../protocol';
import { serverUrl } from '../lib/server';
import type { AuthMode, ConnectionState, Session } from '../types';

const SESSION_KEY = 'obscura.session';

function readSession(): Session | null {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const session = JSON.parse(raw) as Session;
    return session.expiresAt * 1000 > Date.now() ? session : null;
  } catch { return null; }
}

export function useObscura() {
  const socket = useRef(new ObscuraSocket());
  const [connection, setConnection] = useState<ConnectionState>('connecting');
  const [session, setSession] = useState<Session | null>(readSession);
  const sessionRef = useRef(session);
  sessionRef.current = session;
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    const response = await socket.current.request(listConversations());
    if (response.kind === 'error') throw new Error(response.error);
    setConversations(response.conversations ?? []);
  }, []);

  const connect = useCallback(async () => {
    setConnection('connecting');
    try {
      await socket.current.connect(serverUrl, (state) => setConnection(state === 'connected' ? 'connected' : 'disconnected'));
      const currentSession = sessionRef.current;
      if (currentSession?.token) {
        const response = await socket.current.request(authenticateFrame(currentSession.token));
        if (response.kind !== 'auth' || !response.auth) {
          sessionStorage.removeItem(SESSION_KEY);
          setSession(null);
          setError(response.error ?? 'Your session expired. Please sign in again.');
          return;
        }
      }
      setError('');
      if (currentSession?.token) await refresh();
    } catch (reason) {
      setConnection('disconnected');
      setError(reason instanceof Error ? reason.message : 'Server connection failed');
    }
  }, [refresh]);

  useEffect(() => {
    socket.current.setEventHandler((frame) => {
      if (frame.kind === 'message' && frame.message) void refresh().catch(() => undefined);
    });
  }, [refresh]);

  const authenticate = useCallback(async (mode: AuthMode, username: string, password: string) => {
    setBusy(true); setError('');
    try {
      if (connection !== 'connected') await connect();
      if (socket.current.state !== 'connected') throw new Error(`Could not connect to ${serverUrl}`);
      const response = await socket.current.request(mode === 'login' ? login(username, password) : register(username, password));
      if (response.kind !== 'auth' || !response.auth) throw new Error(response.error ?? 'Authentication failed');
      const next = { userId: response.auth.userId, token: response.auth.token, expiresAt: response.auth.expiresAt };
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(next));
      sessionRef.current = next;
      setSession(next);
      await refresh();
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Authentication failed'); }
    finally { setBusy(false); }
  }, [connect, connection, refresh]);

  const createConversation = useCallback(async (username: string) => {
    setBusy(true); setError('');
    try {
      const found = await socket.current.request(findUser(username));
      if (found.kind !== 'user' || !found.user) throw new Error(found.error ?? 'User not found');
      const created = await socket.current.request(createDirectConversation(found.user.id));
      if (created.kind !== 'conversation') throw new Error(created.error ?? 'Could not create conversation');
      await refresh();
      return created.conversationId ?? '';
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Could not start conversation'); return ''; }
    finally { setBusy(false); }
  }, [refresh]);

  const logout = useCallback(() => {
    sessionStorage.removeItem(SESSION_KEY);
    sessionRef.current = null;
    setSession(null); setConversations([]); socket.current.close();
  }, []);

  const disconnect = useCallback(() => socket.current.close(), []);
  const refreshSafe = useCallback(() => refresh().catch((reason) => setError(reason instanceof Error ? reason.message : 'Refresh failed')), [refresh]);

  return { connection, session, conversations, busy, error, connect, refresh: refreshSafe, authenticate, createConversation, logout, disconnect };
}
