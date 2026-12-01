import { ObscuraSocket } from '../protocol';

export const serverUrl = __OBSCURA_SERVER_URL__;
export const socket = new ObscuraSocket();

export function displayTime(timestamp: number): string {
  return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}
