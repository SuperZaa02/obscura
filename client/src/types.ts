export type AuthMode = 'login' | 'register';
export type ConnectionState = 'connecting' | 'connected' | 'disconnected';
export type Session = { userId: string; token: string; expiresAt: number };
export type ChatMessage = { id: string; text: string; time: string; own?: boolean; encrypted?: boolean };
