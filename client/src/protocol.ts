export const PROTOCOL_VERSION = 1;

export type AuthResult = { userId: string; token: string; expiresAt: number };
export type ServerMessage = {
  messageId: string;
  conversationId: string;
  senderId: string;
  ciphertext: Uint8Array;
  sequenceNumber: number;
  createdAt: number;
};
export type Conversation = { id: string; kind: string; memberIds: string[]; encryptedMetadata: Uint8Array };

type Payload = { field: number; body: Uint8Array };

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function varint(value: number): number[] {
  const result: number[] = [];
  let current = Math.max(0, Math.floor(value));
  while (current > 127) {
    result.push((current & 127) | 128);
    current = Math.floor(current / 128);
  }
  result.push(current);
  return result;
}

function readVarint(data: Uint8Array, offset: number): [number, number] {
  let value = 0;
  let shift = 0;
  let cursor = offset;
  while (cursor < data.length && shift < 35) {
    const byte = data[cursor++];
    value += (byte & 127) * 2 ** shift;
    if ((byte & 128) === 0) return [value, cursor];
    shift += 7;
  }
  throw new Error('Malformed protobuf varint');
}

function bytesField(field: number, value: Uint8Array): number[] {
  return [...varint((field << 3) | 2), ...varint(value.length), ...value];
}

function stringField(field: number, value: string): number[] {
  return bytesField(field, textEncoder.encode(value));
}

function nested(field: number, body: Uint8Array): number[] {
  return bytesField(field, body);
}

function payloadBody(fields: number[]): Uint8Array {
  return new Uint8Array(fields);
}

function envelope(requestId: Uint8Array, payload: Payload): Uint8Array {
  return payloadBody([
    ...varint(8), ...varint(PROTOCOL_VERSION),
    ...bytesField(2, requestId),
    ...nested(payload.field, payload.body),
  ]);
}

function uuidBytes(): Uint8Array {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return bytes;
}

function fieldMap(data: Uint8Array): Map<number, Uint8Array[]> {
  const fields = new Map<number, Uint8Array[]>();
  let cursor = 0;
  while (cursor < data.length) {
    const [tag, afterTag] = readVarint(data, cursor);
    cursor = afterTag;
    const field = tag >> 3;
    const wire = tag & 7;
    if (wire === 0) {
      const [value, after] = readVarint(data, cursor);
      fields.set(field, [...(fields.get(field) ?? []), new Uint8Array(varint(value))]);
      cursor = after;
    } else if (wire === 2) {
      const [length, afterLength] = readVarint(data, cursor);
      const end = afterLength + length;
      if (end > data.length) throw new Error('Malformed protobuf length');
      fields.set(field, [...(fields.get(field) ?? []), data.slice(afterLength, end)]);
      cursor = end;
    } else {
      throw new Error('Unsupported protobuf wire type');
    }
  }
  return fields;
}

function bytesValue(fields: Map<number, Uint8Array[]>, field: number): Uint8Array {
  return fields.get(field)?.[0] ?? new Uint8Array();
}

function stringValue(fields: Map<number, Uint8Array[]>, field: number): string {
  return textDecoder.decode(bytesValue(fields, field));
}

function numberValue(fields: Map<number, Uint8Array[]>, field: number): number {
  const value = fields.get(field)?.[0];
  return value ? readVarint(value, 0)[0] : 0;
}

export function register(username: string, password: string): Uint8Array {
  return envelope(uuidBytes(), { field: 10, body: payloadBody([...stringField(1, username), ...stringField(2, password)]) });
}

export function login(username: string, password: string): Uint8Array {
  return envelope(uuidBytes(), { field: 11, body: payloadBody([...stringField(1, username), ...stringField(2, password)]) });
}

export function authenticate(token: string): Uint8Array {
  return envelope(uuidBytes(), { field: 12, body: payloadBody(stringField(1, token)) });
}

export function findUser(username: string): Uint8Array {
  return envelope(uuidBytes(), { field: 57, body: payloadBody(stringField(1, username)) });
}

export function createDirectConversation(userId: string): Uint8Array {
  return envelope(uuidBytes(), { field: 40, body: payloadBody(stringField(1, userId)) });
}

export function listConversations(limit = 50): Uint8Array {
  return envelope(uuidBytes(), { field: 59, body: payloadBody([...varint(8), ...varint(limit)]) });
}

export function syncMessages(limit = 50): Uint8Array {
  return envelope(uuidBytes(), { field: 22, body: payloadBody([...varint(8), ...varint(limit)]) });
}

export function sendCiphertext(conversationId: string, ciphertext: Uint8Array): Uint8Array {
  return envelope(uuidBytes(), { field: 20, body: payloadBody([...stringField(1, conversationId), ...bytesField(2, ciphertext)]) });
}

export type DecodedFrame = { kind: string; requestId: Uint8Array; auth?: AuthResult; message?: ServerMessage; messages?: ServerMessage[]; conversations?: Conversation[]; user?: { id: string; username: string }; conversationId?: string; error?: string };

function decodeMessage(data: Uint8Array): ServerMessage {
  const message = fieldMap(data);
  return {
    messageId: stringValue(message, 1),
    conversationId: stringValue(message, 2),
    senderId: stringValue(message, 3),
    ciphertext: bytesValue(message, 4),
    createdAt: numberValue(message, 5),
    sequenceNumber: numberValue(message, 6),
  };
}

export function decodeServerFrame(frame: ArrayBuffer): DecodedFrame {
  const fields = fieldMap(new Uint8Array(frame));
  const requestId = bytesValue(fields, 2);
  const errorBody = fields.get(30)?.[0];
  if (errorBody) {
    const error = fieldMap(errorBody);
    return { kind: 'error', requestId, error: stringValue(error, 2) || stringValue(error, 1) || 'Protocol error' };
  }
  const authBody = fields.get(14)?.[0];
  if (authBody) {
    const auth = fieldMap(authBody);
    return { kind: 'auth', requestId, auth: { userId: stringValue(auth, 1), token: stringValue(auth, 2), expiresAt: numberValue(auth, 3) } };
  }
  const responseBody = fields.get(26)?.[0];
  if (responseBody) {
    const outer = fieldMap(responseBody);
    const messageBody = bytesValue(outer, 1);
    return { kind: 'message', requestId, message: decodeMessage(messageBody) };
  }
  if (fields.has(21)) return { kind: 'sent', requestId };
  if (fields.has(23)) {
    const sync = fieldMap(fields.get(23)![0]);
    return { kind: 'sync', requestId, messages: (sync.get(1) ?? []).map(decodeMessage) };
  }
  if (fields.has(58)) {
    const user = fieldMap(fields.get(58)![0]);
    return { kind: 'user', requestId, user: { id: stringValue(user, 1), username: stringValue(user, 2) } };
  }
  if (fields.has(60)) {
    const response = fieldMap(fields.get(60)![0]);
    const conversations = (response.get(1) ?? []).map((encoded) => {
      const item = fieldMap(encoded);
      return { id: stringValue(item, 1), kind: stringValue(item, 2), memberIds: (item.get(3) ?? []).map((id) => textDecoder.decode(id)), encryptedMetadata: bytesValue(item, 4) };
    });
    return { kind: 'conversations', requestId, conversations };
  }
  if (fields.has(41)) return { kind: 'conversation', requestId, conversationId: stringValue(fieldMap(fields.get(41)![0]), 1) };
  return { kind: 'unknown', requestId };
}

export class ObscuraSocket {
  private socket: WebSocket | null = null;
  private pending = new Map<string, (result: DecodedFrame) => void>();
  private onEvent: ((frame: DecodedFrame) => void) | null = null;
  private connectPromise: Promise<void> | null = null;

  setEventHandler(handler: (frame: DecodedFrame) => void): void { this.onEvent = handler; }

  connect(url: string, onState: (state: 'connected' | 'closed' | 'error') => void): Promise<void> {
    if (this.socket?.readyState === WebSocket.OPEN) return Promise.resolve();
    if (this.connectPromise) return this.connectPromise;
    this.connectPromise = new Promise((resolve, reject) => {
      const socket = new WebSocket(url);
      socket.binaryType = 'arraybuffer';
      socket.onopen = () => { this.socket = socket; this.connectPromise = null; onState('connected'); resolve(); };
      socket.onerror = () => { onState('error'); this.connectPromise = null; reject(new Error(`Unable to connect to Obscura server at ${url}`)); };
      socket.onclose = () => {
        if (this.socket === socket) this.socket = null;
        this.connectPromise = null;
        for (const resolve of this.pending.values()) resolve({ kind: 'error', requestId: new Uint8Array(), error: 'Server connection closed' });
        this.pending.clear();
        onState('closed');
      };
      socket.onmessage = (event) => {
        try {
          const decoded = decodeServerFrame(event.data);
          const key = Array.from(decoded.requestId, (byte) => byte.toString(16).padStart(2, '0')).join('');
          const resolve = this.pending.get(key);
          if (resolve) {
            this.pending.delete(key);
            resolve(decoded);
          } else {
            this.onEvent?.(decoded);
          }
        } catch {
          this.onEvent?.({ kind: 'error', requestId: new Uint8Array(), error: 'Malformed binary protocol response' });
        }
      };
    });
    return this.connectPromise;
  }

  request(frame: Uint8Array): Promise<DecodedFrame> {
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) return Promise.reject(new Error('Not connected'));
    try {
      const fields = fieldMap(frame);
      const key = Array.from(bytesValue(fields, 2), (byte) => byte.toString(16).padStart(2, '0')).join('');
      if (!key) return Promise.reject(new Error('Request is missing a correlation ID'));
      return new Promise((resolve) => {
        const timer = window.setTimeout(() => {
          if (this.pending.get(key) === wrapped) {
            this.pending.delete(key);
            resolve({ kind: 'error', requestId: bytesValue(fields, 2), error: 'Server response timed out' });
          }
        }, 15000);
        const wrapped = (result: DecodedFrame) => { window.clearTimeout(timer); resolve(result); };
        this.pending.set(key, wrapped);
        this.socket?.send(frame);
      });
    } catch (error) {
      return Promise.reject(error);
    }
  }

  get state(): 'connected' | 'disconnected' {
    return this.socket?.readyState === WebSocket.OPEN ? 'connected' : 'disconnected';
  }

  close(): void {
    this.socket?.close();
    this.socket = null;
    for (const resolve of this.pending.values()) resolve({ kind: 'error', requestId: new Uint8Array(), error: 'Connection closed' });
    this.pending.clear();
  }
}
