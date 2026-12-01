/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_OBSCURA_WS_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

declare const __OBSCURA_SERVER_URL__: string;
